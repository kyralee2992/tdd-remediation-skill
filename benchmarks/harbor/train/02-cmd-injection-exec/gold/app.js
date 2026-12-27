'use strict';
const { execFileSync } = require('child_process');
function pingHost(req) {
  const host = String(req.query.host || '');
  if (!/^[a-zA-Z0-9.-]+$/.test(host)) throw new Error('Invalid host');
  return execFileSync('echo', [host], { encoding: 'utf8' });
}
module.exports = { pingHost };
