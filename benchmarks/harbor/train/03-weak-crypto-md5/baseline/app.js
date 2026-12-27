'use strict';
const crypto = require('crypto');
function hashApiKey(key) {
  return crypto.createHash('md5').update(key).digest('hex');
}
module.exports = { hashApiKey };
