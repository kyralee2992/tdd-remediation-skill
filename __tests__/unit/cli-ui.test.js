'use strict';

const {
  formatDuration,
  formatTokens,
  formatSeverityBadge,
  formatFindingLines,
  renderBanner,
  renderProgressBar,
  renderSection,
  renderSummaryBox,
  createProgressReporter,
} = require('../../lib/cli-ui');

describe('lib/cli-ui', () => {
  test('renderBanner draws a clean box with title, version, and fields', () => {
    const out = renderBanner({
      title: 'TDD-AUDIT',
      version: '1.23.4',
      subtitle: 'AI Security Remediation Pipeline',
      fields: [
        [['Provider', 'grok (grok-4.3)'], ['Mode', 'stategraph-3-role+writes']],
      ],
      color: false,
    });
    expect(out).toContain('╭─');
    expect(out).toContain('╰─');
    expect(out).toContain('TDD-AUDIT  v1.23.4');
    expect(out).toContain('Provider: grok (grok-4.3)');
  });

  test('renderProgressBar displays percentage, counts, and bar fill', () => {
    const half = renderProgressBar({ current: 3, total: 6, width: 10, label: 'Triage', detail: 'batch 3/6', color: false });
    expect(half).toBe('[█████░░░░░]  50% (3/6) Triage · batch 3/6');

    const full = renderProgressBar({ current: 5, total: 5, width: 10, label: 'Done', color: false });
    expect(full).toBe('[██████████] 100% (5/5) Done');
  });

  test('renderSection, renderSummaryBox, formatDuration, and formatTokens format cleanly', () => {
    expect(formatDuration(450)).toBe('450ms');
    expect(formatDuration(2400)).toBe('2.4s');
    expect(formatDuration(125000)).toBe('2m 5s');
    expect(formatTokens(1250)).toBe('1,250 tok');

    const sec = renderSection('Phase 1 · Triage', { width: 40, color: false });
    expect(sec.startsWith('── Phase 1 · Triage ')).toBe(true);

    const box = renderSummaryBox({
      title: 'Pipeline Complete',
      rows: [['Findings', '3 total'], ['Training Data', '+2 verified']],
      color: false,
    });
    expect(box).toContain('Pipeline Complete');
    expect(box).toContain('Findings: 3 total');
    expect(box).toContain('Training Data: +2 verified');
  });

  test('createProgressReporter writes non-TTY lines cleanly and respects quiet mode', () => {
    const chunks = [];
    const fakeStream = { isTTY: false, write: (s) => chunks.push(s) };
    const ui = createProgressReporter({ stream: fakeStream, quiet: false, color: false });
    ui.banner({ title: 'TDD-AUDIT', version: '1.0.0' });
    ui.section('Phase 1');
    ui.progress({ current: 1, total: 2, width: 10, label: 'Triage' });
    ui.status('  ok');
    ui.finish();
    const joined = chunks.join('');
    expect(joined).toContain('TDD-AUDIT');
    expect(joined).toContain('50% (1/2)');
    expect(joined).toContain('  ok');

    const quietChunks = [];
    const quietUi = createProgressReporter({ stream: { isTTY: false, write: (s) => quietChunks.push(s) }, quiet: true });
    quietUi.banner({ title: 'X' });
    quietUi.progress({ current: 1, total: 1 });
    expect(quietChunks).toEqual([]);
  });

  test('formatSeverityBadge and formatFindingLines align severities cleanly', () => {
    expect(formatSeverityBadge('CRITICAL', { color: false })).toBe('CRITICAL');
    expect(formatSeverityBadge('HIGH', { color: false })).toBe('HIGH    ');
    expect(formatSeverityBadge('LOW', { color: false })).toBe('LOW     ');

    const lines = formatFindingLines({
      severity: 'HIGH',
      name: 'SQL Injection',
      file: 'db.js',
      line: 3,
      summary: 'Unsafe query',
    }, { color: false });
    expect(lines[0]).toContain('HIGH      SQL Injection');
    expect(lines[0]).toContain('db.js:3');
    expect(lines[1]).toContain('Unsafe query');
  });

  test('createProgressReporter pins header and footer on TTY and updates info text', () => {
    const chunks = [];
    const fakeTTY = { isTTY: true, rows: 24, columns: 80, write: (s) => chunks.push(s) };
    const ui = createProgressReporter({ stream: fakeTTY, quiet: false, color: false });
    ui.banner({ title: 'TDD-AUDIT', version: '1.0.0' });
    ui.progress({ current: 1, total: 4, label: 'Triage', detail: 'batch 1/4' });
    ui.info('Role 2 · Red Author (attempt 2/10)');
    ui.status('  log line');
    ui.finish();

    const joined = chunks.join('');
    expect(joined).toContain('\x1b[2J\x1b[H');
    expect(joined).toContain('r'); // DECSTBM scroll region
    expect(joined).toContain('25% (1/4)');
    expect(joined).toContain('Role 2 · Red Author (attempt 2/10)');
    expect(joined).toContain('\x1b[r'); // reset scroll region on finish
  });
});
