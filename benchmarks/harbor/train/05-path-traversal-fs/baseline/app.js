'use strict';
const path = require('path');
function resolveUploadPath(baseDir, req) {
  return path.join(baseDir, req.params.file);
}
module.exports = { resolveUploadPath };
