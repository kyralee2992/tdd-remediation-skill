'use strict';
const crypto = require('crypto');
function generateSessionKeyPair() {
  return crypto.generateKeyPairSync('ml-kem-768');
}
module.exports = { generateSessionKeyPair };
