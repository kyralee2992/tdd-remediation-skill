'use strict';
function findUser(userId) {
  return { text: 'SELECT id, email FROM users WHERE id = $1', params: [String(userId)] };
}
module.exports = { findUser };
