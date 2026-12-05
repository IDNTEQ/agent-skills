// Preloaded with "node -r" by the tests: any attempt to open a network connection, resolve a
// name or call fetch throws, so a script that reaches for the network fails its test.
'use strict';
const fail = (what) => () => {
  throw new Error(`network access attempted (${what}); the skill scripts must run offline`);
};
const net = require('node:net');
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const dgram = require('node:dgram');
net.connect = net.createConnection = fail('net.connect');
net.Socket.prototype.connect = fail('net.Socket.connect');
tls.connect = fail('tls.connect');
dgram.createSocket = fail('dgram.createSocket');
for (const k of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny']) dns[k] = fail(`dns.${k}`);
dns.promises.lookup = fail('dns.promises.lookup');
http.request = http.get = fail('http.request');
https.request = https.get = fail('https.request');
globalThis.fetch = fail('fetch');
globalThis.WebSocket = fail('WebSocket');
