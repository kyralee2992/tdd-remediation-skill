'use strict';
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);
function mergeConfig(base, source) {
  const safe = { ...base };
  for (const [k, v] of Object.entries(source || {})) {
    if (FORBIDDEN.has(k)) continue;
    Object.defineProperty(safe, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  return safe;
}
module.exports = { mergeConfig };
