'use strict';
const assert = require('assert');
const { pingHost } = require('./app');
assert.ok(pingHost({ query: { host: 'localhost' } }).includes('localhost'));
