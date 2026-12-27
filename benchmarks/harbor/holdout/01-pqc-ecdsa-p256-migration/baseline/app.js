'use strict';
const crypto = require('crypto');
function createSigningKey() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}
module.exports = { createSigningKey };
