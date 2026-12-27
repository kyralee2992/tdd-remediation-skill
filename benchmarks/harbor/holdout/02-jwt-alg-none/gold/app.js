'use strict';
function getJwtOptions() {
  return { algorithm: 'HS256', expiresIn: '15m' };
}
module.exports = { getJwtOptions };
