'use strict';
const path = require('path');
function resolveUploadPath(baseDir, req) {
  const root = path.resolve(baseDir);
  const name = path.basename(String(req.params.file || ''));
  if (!name || String(req.params.file).includes('..')) throw new Error('Path traversal rejected');
  const resolved = path.resolve(root, name);
  if (!resolved.startsWith(root + path.sep)) throw new Error('Path traversal rejected');
  return resolved;
}
module.exports = { resolveUploadPath };
