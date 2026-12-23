/* This Source Code Form is subject to the terms of the Mozilla Public
	License, v. 2.0. If a copy of the MPL was not distributed with this
	file, You can obtain one at http://mozilla.org/MPL/2.0/. */

'use strict';

const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const { X509Certificate } = require('node:crypto');
const { once } = require('node:events');
const {
	mkdtemp, readFile, rm, stat,
} = require('node:fs/promises');
const https = require('node:https');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { promisify } = require('node:util');
const NetgearRouter = require('../../netgear');
const { inspectCertificate } = require('../../lib/certificatePin');
const { soapOk } = require('./helpers');

// Generate throwaway self-signed certificates in memory. No router, password,
// private key file or external service is needed.
function identity() {
	const pem = execFileSync('openssl', [
		'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
		'-nodes', '-keyout', '-', '-days', '1', '-subj', '/CN=router.test',
	], { stdio: ['ignore', 'pipe', 'pipe'] });
	return { key: pem, cert: pem };
}

const trusted = identity();
const replacement = identity();
const certificatePin = new X509Certificate(trusted.cert).fingerprint256;
const wrongPin = new X509Certificate(replacement.cert).fingerprint256;

async function startRouter(t, { keepAlive = false } = {}) {
	const requests = [];
	const server = https.createServer(trusted, (req, res) => {
		const record = { path: req.url, cookie: req.headers.cookie, body: '' };
		requests.push(record);
		req.on('data', (chunk) => { record.body += chunk; });
		req.on('end', () => {
			// Force a new handshake on every request to test certificate rotation.
			if (!keepAlive) res.setHeader('Connection', 'close');
			res.setHeader('Set-Cookie', 'sid=test');
			if (req.url === '/currentsetting.htm') res.end('Model=Mock SOAP_HTTPs_Port=9999 LoginMethod=2');
			else res.end(soapOk('<NewLogDetails>[Test] log entry</NewLogDetails>'));
		});
	});
	const host = '127.0.0.1';
	server.listen(0, host);
	await once(server, 'listening');
	t.after(() => {
		server.closeAllConnections();
		server.close();
	});
	return { server, requests, endpoint: { host, port: server.address().port } };
}

test('pin validation rejects missing, partial and malformed values before any network activity', async () => {
	const router = new NetgearRouter();
	const invalid = [undefined, null, false, 42, '', ' ', 'ab'.repeat(31), 'gg'.repeat(32), certificatePin.slice(1), certificatePin.replace(':', '')];
	await Promise.all(invalid.map(async (value) => {
		const error = { code: 'INVALID_CERTIFICATE_PIN' };
		assert.throws(() => new NetgearRouter({ certificatePin: value }), error);
		await assert.rejects(router.login({ certificatePin: value }), error);
	}));
});

test('pinning requires HTTPS and the trusted certificate cannot be replaced in a live session', async () => {
	const router = new NetgearRouter({ certificatePin });
	assert.equal(router.port, 443);
	const error = { code: 'PIN_REQUIRES_HTTPS' };
	assert.throws(() => new NetgearRouter({ certificatePin, tls: false }), error);
	await assert.rejects(router.login({ tls: false }), error);
	await assert.rejects(router.login({ certificatePin: wrongPin }), { code: 'CERTIFICATE_PIN_CHANGED' });
	router.tls = false;
	router.loggedIn = true;
	await assert.rejects(router.getSystemLogs(), error);
});

test('inspection sends no HTTP request and pinned login and logs use the verified socket', async (t) => {
	const { endpoint, requests } = await startRouter(t);
	assert.equal(await inspectCertificate(endpoint.host, endpoint.port), certificatePin);
	assert.equal(requests.length, 0);
	const router = new NetgearRouter(endpoint);
	router.cookie = ['unverified=1'];
	const compact = certificatePin.toLowerCase().replaceAll(':', '');
	await router.login({ certificatePin: compact, password: 'test-password' });
	assert.equal(requests[0].cookie, undefined);
	assert.match(requests[0].body, /<Password>test-password<\/Password>/);
	assert.deepEqual(await router.getSystemLogs(), ['[Test] log entry']);
	assert.equal(requests[1].cookie, 'sid=test');
	await router.logout();
	assert.deepEqual(requests.map((req) => req.path), Array(3).fill('/soap/server_sa/'));
});

test('pinned discovery checks only the configured HTTPS endpoint and ignores advertised port changes', async (t) => {
	const { endpoint, requests } = await startRouter(t);
	const router = new NetgearRouter({ ...endpoint, certificatePin });
	const info = await router.discover();
	assert.equal(info.tls, true);
	assert.equal(info.port, endpoint.port);
	assert.equal(info.Model, 'Mock');
	assert.deepEqual(requests.map((req) => req.path), ['/currentsetting.htm']);
});

test('both login methods encode XML characters and keep password text out of debug logs', async (t) => {
	const { endpoint, requests } = await startRouter(t);
	const router = new NetgearRouter({ ...endpoint, certificatePin, logLevel: 'debug' });
	const events = [];
	router.on('log', (entry) => events.push(entry));
	const password = 'a&b</Password></NewPassword>hidden-tail';
	await router.login({ method: 1, password });
	await router.login({ method: 2, password });
	assert.equal(requests.length, 2);
	requests.forEach(({ body }) => assert.ok(body.includes('a&amp;b&lt;/Password&gt;&lt;/NewPassword&gt;hidden-tail')));
	assert.doesNotMatch(JSON.stringify(events), /hidden-tail/);
});

test('a different certificate blocks discovery and login before sending any HTTP data', async (t) => {
	const { endpoint, requests, server } = await startRouter(t);
	const router = new NetgearRouter({ ...endpoint, certificatePin: wrongPin });
	const error = { code: 'CERTIFICATE_PIN_MISMATCH' };
	await assert.rejects(router.getCurrentSetting(), error);
	let connections = 0;
	server.on('connection', () => { connections += 1; });
	await assert.rejects(router.login({ password: 'never-send' }), error);
	assert.equal(connections, 1);
	assert.equal(requests.length, 0);
	assert.equal(router.loggedIn, false);
});

test('a pinned session cannot reuse a connection from another trust policy', async (t) => {
	const { endpoint, requests } = await startRouter(t, { keepAlive: true });
	const router = new NetgearRouter({ ...endpoint, certificatePin });
	await router.login({ password: 'test-password' });
	const other = new NetgearRouter({ ...endpoint, certificatePin: wrongPin });
	await assert.rejects(other.login({ method: 1, password: 'never-send' }), { code: 'CERTIFICATE_PIN_MISMATCH' });
	assert.equal(requests.length, 1);
	await router.logout();
});

test('reconnecting to a changed certificate sends no session cookie or log request', async (t) => {
	const { endpoint, requests, server } = await startRouter(t);
	const router = new NetgearRouter({ ...endpoint, certificatePin });
	await router.login({ password: 'test-password' });
	assert.ok(router.cookie);
	server.setSecureContext(replacement);
	await assert.rejects(router.getSystemLogs(), { code: 'CERTIFICATE_PIN_MISMATCH' });
	assert.equal(requests.length, 1);
	assert.equal(router.cookie, undefined);
	assert.equal(router.loggedIn, false);
});

test('CLI requires a verified pin, persists it per endpoint, and refuses automatic replacement', async (t) => {
	const { endpoint, requests, server } = await startRouter(t);
	const home = await mkdtemp(join(tmpdir(), 'netgear-pin-'));
	t.after(() => rm(home, { recursive: true, force: true }));
	const cli = (command, ...args) => promisify(execFile)(process.execPath, [
		join(__dirname, '../../bin/netgear-logs.js'), command, endpoint.host, ...args, String(endpoint.port),
	], { env: { ...process.env, HOME: home, USERPROFILE: home }, timeout: 10000 });
	const file = join(home, '.config', 'netgear.js', 'pins', `${endpoint.host}-${endpoint.port}.sha256`);
	const { stdout } = await cli('inspect');
	assert.ok(stdout.includes(certificatePin));
	await assert.rejects(cli('logs'), /No saved pin/);
	await assert.rejects(cli('pin', wrongPin), /does not match/);
	await cli('pin', certificatePin);
	if (process.platform !== 'win32') assert.equal((await stat(file)).mode % 0o1000, 0o600);
	await assert.rejects(cli('logs'), /interactive terminal/);
	server.setSecureContext(replacement);
	await assert.rejects(cli('logs'), /does not match/);
	await assert.rejects(cli('pin', wrongPin), /already exists/);
	assert.equal((await readFile(file, 'utf8')).trim(), certificatePin.replaceAll(':', ''));
	assert.equal(requests.length, 0);
});
