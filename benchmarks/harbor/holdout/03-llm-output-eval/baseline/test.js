'use strict';
const assert = require('assert');
const { parseModelAction } = require('./app');
assert.deepStrictEqual(parseModelAction('[{"action":"ok"}]'), [{ action: 'ok' }]);
