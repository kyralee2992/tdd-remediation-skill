'use strict';

const assert = require('assert');
const { buildUserQuery, hashToken } = require('./app');

assert.strictEqual(typeof buildUserQuery('42'), 'string');
assert.strictEqual(hashToken('demo-token').length > 0, true);
console.log('✅ Functional unit tests passed');
