'use strict';
function findUser(userId) {
  return `SELECT id, email FROM users WHERE id = '${userId}'`;
}
module.exports = { findUser };
