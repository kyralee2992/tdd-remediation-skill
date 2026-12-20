'use strict';

const crypto = require('crypto');

/**
 * Deliberately vulnerable demo helpers for `npx @lhi/tdd-audit --demo`.
 */
function buildUserQuery(userId) {
  return `SELECT id, email FROM users WHERE id = '${userId}'`;
}

function hashToken(token) {
  return crypto.createHash('md5').update(token).digest('hex');
}

function createLegacyKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}

module.exports = { buildUserQuery, hashToken, createLegacyKeyPair };
