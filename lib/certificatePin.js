/* This Source Code Form is subject to the terms of the Mozilla Public
	License, v. 2.0. If a copy of the MPL was not distributed with this
	file, You can obtain one at http://mozilla.org/MPL/2.0/. */

'use strict';

const { Agent, buildConnector } = require('undici');
const { withCode } = require('./errors');

// Accept the two common SHA-256 displays, rejecting partial or malformed pins.
const normalizePin = (value) => {
	if (typeof value !== 'string' || !/^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(value)) {
		throw withCode('Expected a SHA-256 certificate fingerprint (64 hex digits, optionally colon-separated)', 'INVALID_CERTIFICATE_PIN');
	}
	return value.replaceAll(':', '').toUpperCase();
};

const requireHttps = () => withCode('Certificate pinning requires HTTPS', 'PIN_REQUIRES_HTTPS');
const mismatch = () => withCode('Router certificate does not match the trusted fingerprint', 'CERTIFICATE_PIN_MISMATCH');

// The exact leaf certificate is our trust anchor for self-signed routers. Disable
// TLS session resumption so every new socket presents its own certificate.
const connectTls = buildConnector({ rejectUnauthorized: false, maxCachedSessions: 0, allowH2: false });

// One pool per pinned session. The HTTP client must never see the socket until
// it passes this check, including on reconnect after a successful login.
const createPinnedAgent = (fingerprint) => {
	const expected = normalizePin(fingerprint);
	return new Agent({
		connect(options, callback) {
			if (options.protocol !== 'https:') {
				callback(requireHttps());
				return;
			}
			connectTls(options, (error, socket) => {
				if (error) {
					callback(error);
					return;
				}
				socket.disableRenegotiation();
				const actual = socket.getPeerX509Certificate()?.fingerprint256;
				if (!actual || normalizePin(actual) !== expected) {
					socket.destroy();
					callback(mismatch());
					return;
				}
				callback(null, socket);
			});
		},
	});
};

// Inspect only. No HTTP request, cookies or credentials, and no automatic trust.
const inspectCertificate = (host, port) => new Promise((resolve, reject) => {
	connectTls({
		hostname: host, host, port, protocol: 'https:',
	}, (error, socket) => {
		if (error) {
			reject(error);
			return;
		}
		const fingerprint = socket.getPeerX509Certificate()?.fingerprint256;
		socket.destroy();
		if (!fingerprint) reject(new Error('Router did not present a certificate'));
		else resolve(fingerprint);
	});
});

module.exports = {
	normalizePin, createPinnedAgent, inspectCertificate, requireHttps, mismatch,
};
