'use strict';

const { sanitizeTerminalText, formatFindingLines } = require('../../lib/cli-ui');

describe('Terminal escape / OSC injection prevention in CLI UI', () => {
  test('strips OSC title sequences, CSI screen clear, and C0 control chars from finding output', () => {
    const malicious = '\x1b]2;PWNED\x07\x1b[2J\x1b[HSQL Injection\x00';
    expect(sanitizeTerminalText(malicious)).toBe('SQL Injection');

    const lines = formatFindingLines({
      severity: 'CRITICAL',
      name: malicious,
      file: 'src/\x1b[31mapp.js',
      line: 12,
      summary: 'bad\x1b]0;title\x1b\\query',
    }, { color: false });

    const out = lines.join('\n');
    expect(out).not.toContain('\x1b');
    expect(out).not.toContain('\x07');
    expect(out).toContain('SQL Injection');
    expect(out).toContain('src/app.js:12');
    expect(out).toContain('badquery');
  });
});
