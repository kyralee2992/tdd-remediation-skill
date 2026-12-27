'use strict';
const assert = require('assert');
const { getJwtOptions } = require('./app');
assert.strictEqual(getJwtOptions().expiresIn, '15m');
