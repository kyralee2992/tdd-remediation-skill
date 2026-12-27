'use strict';
const assert = require('assert');
const { generateSessionKeyPair } = require('./app');
const kp = generateSessionKeyPair();
assert.ok(kp.publicKey && kp.privateKey);
