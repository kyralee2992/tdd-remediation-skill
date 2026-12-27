'use strict';
function getJwtOptions() {
  return { algorithm: 'none', expiresIn: '15m' };
}
module.exports = { getJwtOptions };
