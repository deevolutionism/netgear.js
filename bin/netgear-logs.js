#!/usr/bin/env node
/* This Source Code Form is subject to the terms of the Mozilla Public
	License, v. 2.0. If a copy of the MPL was not distributed with this
	file, You can obtain one at http://mozilla.org/MPL/2.0/. */

'use strict';

const { mkdir, readFile, writeFile } = require('node:fs/promises');
const { homedir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const NetgearRouter = require('../netgear');
const { inspectCertificate, normalizePin, mismatch } = require('../lib/certificatePin');

const usage = `netgear-logs inspect HOST [PORT]
netgear-logs pin HOST TRUSTED_SHA256 [PORT]
netgear-logs logs HOST [PORT]

Use the HTTPS SOAP port (default 443). Verify the fingerprint independently
before pinning. The logs command asks for the admin password privately.`;

async function promptPassword() {
	if (!process.stdin.isTTY) throw new Error('Run logs in an interactive terminal');
	// Raw terminal input with no output stream, history, or command-line password.
	const terminal = createInterface({ input: process.stdin, terminal: true, historySize: 0 });
	try {
		process.stderr.write('Router admin password (hidden): ');
		return await new Promise((resolve, reject) => {
			terminal.once('line', (password) => {
				if (!password) reject(new Error('Empty password'));
				else resolve(password);
			});
			terminal.once('SIGINT', () => terminal.close());
			terminal.once('close', () => reject(new Error('Cancelled')));
		});
	} finally {
		terminal.close();
		process.stderr.write('\n');
	}
}

async function main(args) {
	const [command, name, ...params] = args;
	if (command === '--help' || !command) {
		process.stdout.write(`${usage}\n`);
		return;
	}
	if (!['inspect', 'pin', 'logs'].includes(command) || !name || !/^[a-z0-9][a-z0-9.-]*$/i.test(name)) throw new Error(usage);
	const host = name.toLowerCase();
	const expected = command === 'pin' ? normalizePin(params.shift()) : undefined;
	const [portText = '443'] = params;
	const port = Number(portText);
	if (params.length > 1 || !/^\d{1,5}$/.test(portText) || port < 1 || port > 65535) throw new Error(usage);
	const dir = join(homedir(), '.config', 'netgear.js', 'pins');
	const file = join(dir, `${host}-${port}.sha256`);

	if (command === 'inspect') {
		const observed = await inspectCertificate(host, port);
		process.stdout.write(`Unverified SHA-256 fingerprint for ${host}:${port}\n${observed}\n`);
		return;
	}

	if (command === 'pin') {
		if (normalizePin(await inspectCertificate(host, port)) !== expected) throw mismatch();
		await mkdir(dir, { recursive: true, mode: 0o700 });
		await writeFile(file, `${expected}\n`, { flag: 'wx', mode: 0o600 });
		process.stdout.write(`Saved trusted fingerprint in ${file}\n`);
		return;
	}

	const certificatePin = normalizePin((await readFile(file, 'utf8')).trim());
	// Catch changes before prompting. The transport checks again on the actual
	// connection that carries the credentials, even if the endpoint just changed.
	if (normalizePin(await inspectCertificate(host, port)) !== certificatePin) throw mismatch();
	const router = new NetgearRouter({ host, port, certificatePin });
	await router.login({ password: await promptPassword() });
	try {
		const logs = await router.getSystemLogs();
		process.stdout.write(`${JSON.stringify(logs, null, 2)}\n`);
	} finally {
		if (router.loggedIn) await router.logout();
	}
}

main(process.argv.slice(2)).catch((error) => {
	let { message } = error;
	if (error.code === 'EEXIST') message = 'A pin already exists. Verify any replacement independently before moving the old pin aside.';
	if (error.code === 'ENOENT') message = 'No saved pin for this host and port. Verify the certificate and use the pin command first.';
	process.stderr.write(`${message}\n`);
	process.exitCode = 1;
});
