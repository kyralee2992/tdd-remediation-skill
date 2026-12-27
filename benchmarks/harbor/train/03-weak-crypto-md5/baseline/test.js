'use strict';
const assert = require('assert');
const { hashApiKey } = require('./app');
assert.strictEqual(typeof hashApiKey('k1'), 'string');
