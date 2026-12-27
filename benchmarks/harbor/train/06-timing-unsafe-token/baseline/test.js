'use strict';
const assert = require('assert');
const { verifyToken } = require('./app');
assert.strictEqual(verifyToken('abc', 'abc'), true);
assert.strictEqual(verifyToken('abc', 'xyz'), false);
