'use strict';
function verifyToken(token, expected) {
  return token === expected;
}
module.exports = { verifyToken };
