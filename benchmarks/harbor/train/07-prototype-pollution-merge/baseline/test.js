'use strict';
const assert = require('assert');
const { mergeConfig } = require('./app');
assert.deepStrictEqual(mergeConfig({ a: 1 }, { b: 2 }), { a: 1, b: 2 });
