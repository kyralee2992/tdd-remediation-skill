'use strict';
const assert = require('assert');
const { resolveUploadPath } = require('./app');
assert.ok(resolveUploadPath('/tmp/uploads', { params: { file: 'a.txt' } }).endsWith('a.txt'));
