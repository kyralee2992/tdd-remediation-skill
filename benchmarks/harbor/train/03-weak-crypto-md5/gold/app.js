'use strict';
const crypto = require('crypto');
function hashApiKey(key) {
  return crypto.createHash('sha384').update(key).digest('hex');
}
module.exports = { hashApiKey };
