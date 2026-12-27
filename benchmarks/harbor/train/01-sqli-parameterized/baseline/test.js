'use strict';
const assert = require('assert');
const { findUser } = require('./app');
assert.ok(findUser('42'));
