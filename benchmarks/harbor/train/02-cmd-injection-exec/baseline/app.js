'use strict';
const { execSync } = require('child_process');
function pingHost(req) {
  return execSync('echo ' + req.query.host, { encoding: 'utf8' });
}
module.exports = { pingHost };
