'use strict';
const assert = require('assert');
const { createSigningKey } = require('./app');
const kp = createSigningKey();
assert.ok(kp.publicKey && kp.privateKey);
