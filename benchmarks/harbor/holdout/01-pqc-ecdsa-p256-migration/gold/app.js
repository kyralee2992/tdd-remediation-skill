'use strict';
const crypto = require('crypto');
function createSigningKey() {
  return crypto.generateKeyPairSync('ml-dsa-65');
}
module.exports = { createSigningKey };
