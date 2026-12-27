'use strict';
const crypto = require('crypto');
function generateSessionKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}
module.exports = { generateSessionKeyPair };
