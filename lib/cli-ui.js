'use strict';

/**
 * Zero-dependency CLI UI primitives:
 *   - Box-drawn header banners
 *   - Progress bars with percent done and phase labels
 *   - Section dividers and summary ledgers
 *
 * Respects NO_COLOR and non-TTY streams cleanly.
 */

const { stripAnsi } = require('./term-format');

const C = {
  reset:  '\x1b[0m',
  bold:   '\x1b[1m',
  dim:    '\x1b[2m',
  cyan:   '\x1b[36m',
  green:  '\x1b[32m',
  yellow: '\x1b[33m',
  red:    '\x1b[31m',
  blue:   '\x1b[34m',
};

function sanitizeTerminalText(str) {
  return String(str || '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '') // OSC sequences
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')             // CSI sequences
    .replace(/\x1b[@-Z\\-_]/g, '')                       // 2-byte ESC sequences
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');   // C0/DEL control chars
}

function shouldUseColor(stream = process.stderr, override = undefined) {
  if (override !== undefined) return Boolean(override);
  return Boolean(stream && stream.isTTY && !process.env.NO_COLOR);
}

function paint(text, code, useColor) {
  return useColor ? `${code}${text}${C.reset}` : text;
}

function formatDuration(ms) {
  const totalMs = Math.max(0, Number(ms) || 0);
  if (totalMs < 1000) return `${Math.round(totalMs)}ms`;
  const secs = totalMs / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

function formatTokens(n) {
  const val = Math.max(0, Math.round(Number(n) || 0));
  return `${val.toLocaleString('en-US')} tok`;
}

function padVisible(str, targetWidth) {
  const visible = stripAnsi(str).length;
  return str + ' '.repeat(Math.max(0, targetWidth - visible));
}

/**
 * Render a clean box-drawn header banner.
 */
function renderBanner({
  title = 'TDD-AUDIT',
  version = '',
  subtitle = '',
  fields = [],
  color = undefined,
} = {}) {
  const useColor = shouldUseColor(process.stderr, color);
  const headParts = [paint(title, `${C.bold}${C.cyan}`, useColor)];
  if (version) headParts.push(paint(`v${version}`, C.dim, useColor));
  if (subtitle) headParts.push(paint(`·  ${subtitle}`, C.dim, useColor));
  const contentLines = [headParts.join('  ')];

  for (const row of fields) {
    if (!row) continue;
    if (Array.isArray(row)) {
      const formatted = row
        .filter(([, v]) => v !== undefined && v !== null && v !== '')
        .map(([k, v]) => `${paint(`${k}:`, C.dim, useColor)} ${v}`)
        .join(paint('  ·  ', C.dim, useColor));
      if (formatted) contentLines.push(formatted);
    } else {
      contentLines.push(String(row));
    }
  }

  const innerWidth = Math.max(
    56,
    ...contentLines.map(l => stripAnsi(l).length)
  );
  const border = (s) => paint(s, C.dim, useColor);
  const top = border(`╭─${'─'.repeat(innerWidth)}─╮`);
  const bot = border(`╰─${'─'.repeat(innerWidth)}─╯`);
  const body = contentLines.map(l => `${border('│')} ${padVisible(l, innerWidth)} ${border('│')}`);
  return [top, ...body, bot].join('\n');
}

/**
 * Render a progress bar with percentage and count.
 * Example: [████████████░░░░░░░░░░░░]  50% (3/6)  Triage · batch 3/6
 */
function renderProgressBar({
  current = 0,
  total = 1,
  width = 24,
  label = '',
  detail = '',
  color = undefined,
} = {}) {
  const useColor = shouldUseColor(process.stderr, color);
  const safeTotal = Math.max(1, Number(total) || 1);
  const safeCurrent = Math.max(0, Math.min(safeTotal, Number(current) || 0));
  const ratio = safeCurrent / safeTotal;
  const pct = Math.round(ratio * 100);
  const filled = Math.round(ratio * width);
  const empty = Math.max(0, width - filled);

  const barFilled = paint('█'.repeat(filled), pct === 100 ? C.green : C.cyan, useColor);
  const barEmpty = paint('░'.repeat(empty), C.dim, useColor);
  const pctStr = paint(`${String(pct).padStart(3, ' ')}%`, C.bold, useColor);
  const countStr = paint(`(${safeCurrent}/${safeTotal})`, C.dim, useColor);

  const parts = [`[${barFilled}${barEmpty}]`, pctStr, countStr];
  if (label) parts.push(paint(label, C.bold, useColor));
  if (detail) parts.push(paint(`· ${detail}`, C.dim, useColor));
  return parts.join(' ');
}

function renderSection(title, { width = 66, color = undefined } = {}) {
  const useColor = shouldUseColor(process.stderr, color);
  const prefix = `── ${title} `;
  const fill = Math.max(4, width - stripAnsi(prefix).length);
  return paint(`${prefix}${'─'.repeat(fill)}`, C.dim, useColor);
}

function renderSummaryBox({ title = 'Summary', rows = [], color = undefined } = {}) {
  const useColor = shouldUseColor(process.stdout, color);
  const lines = [paint(title, `${C.bold}${C.cyan}`, useColor)];
  for (const [k, v] of rows) {
    if (v === undefined || v === null || v === '') continue;
    lines.push(`  ${paint(`${k}:`, C.dim, useColor)} ${v}`);
  }
  const innerWidth = Math.max(48, ...lines.map(l => stripAnsi(l).length));
  const border = (s) => paint(s, C.dim, useColor);
  const top = border(`╭─${'─'.repeat(innerWidth)}─╮`);
  const bot = border(`╰─${'─'.repeat(innerWidth)}─╯`);
  const body = lines.map(l => `${border('│')} ${padVisible(l, innerWidth)} ${border('│')}`);
  return [top, ...body, bot].join('\n');
}

const SEVERITY_STYLE = {
  CRITICAL: { label: 'CRITICAL', code: `${C.bold}${C.red}` },
  HIGH:     { label: 'HIGH',     code: `${C.bold}${C.yellow}` },
  MEDIUM:   { label: 'MEDIUM',   code: C.cyan },
  LOW:      { label: 'LOW',      code: C.dim },
};

function formatSeverityBadge(severity, { color = undefined } = {}) {
  const useColor = shouldUseColor(process.stdout, color);
  const key = String(severity || 'LOW').toUpperCase();
  const style = SEVERITY_STYLE[key] || { label: key.slice(0, 8), code: C.dim };
  const padded = style.label.padEnd(8, ' ');
  return paint(padded, style.code, useColor);
}

function formatFindingLines(finding, { color = undefined, indent = '  ' } = {}) {
  const useColor = shouldUseColor(process.stdout, color);
  const badge = formatSeverityBadge(finding.severity, { color: useColor });
  const name = paint(sanitizeTerminalText(finding.name || 'Issue'), C.bold, useColor);
  const loc = paint(`${sanitizeTerminalText(finding.file || '')}:${Number(finding.line) || 1}`, C.dim, useColor);
  const testTag = finding.inTestFile ? paint(' (test)', C.dim, useColor) : '';
  const namePad = Math.max(2, 38 - stripAnsi(name).length);
  const lines = [`${indent}${badge}  ${name}${' '.repeat(namePad)}${loc}${testTag}`];
  const detail = sanitizeTerminalText(finding.summary || finding.snippet || '').replace(/\s+/g, ' ').trim();
  if (detail) {
    lines.push(`${indent}${' '.repeat(10)}${paint(detail.slice(0, 92), C.dim, useColor)}`);
  }
  return lines;
}

/**
 * Progress reporter with:
 *   - Persistent header banner + persistent bottom progress bar & changing info text on TTY
 *   - Clean single-line output in non-TTY / CI / test environments
 */
function createProgressReporter({ stream = process.stderr, quiet = false, color = undefined } = {}) {
  const isTTY = Boolean(stream && stream.isTTY && (stream.rows || 24) >= 14);
  const useColor = shouldUseColor(stream, color);
  let activeRegion = false;
  let headerLinesCount = 0;
  let lastProgress = null;
  let lastInfo = '';
  let exitHooked = false;

  const getRows = () => Math.max(14, Number(stream.rows) || 24);

  const drawFooter = () => {
    if (!isTTY || !activeRegion || quiet) return;
    const rows = getRows();
    const cols = Math.max(40, Number(stream.columns) || 80);
    const barLine = lastProgress
      ? '  ' + renderProgressBar({ ...lastProgress, detail: '', color: useColor })
      : paint('  [░░░░░░░░░░░░░░░░░░░░░░░░]   0%', C.dim, useColor);
    const infoLine = lastInfo
      ? '  ' + paint(stripAnsi(lastInfo).slice(0, cols - 4), C.dim, useColor)
      : '';
    const rule = paint('─'.repeat(Math.min(cols, 72)), C.dim, useColor);

    stream.write('\x1b7');
    stream.write(`\x1b[${rows - 2};1H\x1b[2K${rule}`);
    stream.write(`\x1b[${rows - 1};1H\x1b[2K${barLine}`);
    stream.write(`\x1b[${rows};1H\x1b[2K${infoLine}`);
    stream.write('\x1b8');
  };

  const cleanup = () => {
    if (!activeRegion) return;
    activeRegion = false;
    const rows = getRows();
    stream.write('\x1b[r');
    stream.write(`\x1b[${rows};1H\n`);
  };

  return {
    useColor,
    banner(opts) {
      if (quiet) return;
      const rendered = renderBanner({ ...opts, color: useColor });
      if (isTTY) {
        const lines = rendered.split('\n');
        headerLinesCount = lines.length;
        const rows = getRows();
        const scrollTop = Math.min(rows - 4, headerLinesCount + 2);
        const scrollBottom = Math.max(scrollTop + 2, rows - 3);

        stream.write('\x1b[2J\x1b[H');
        stream.write(rendered + '\n\n');
        stream.write(`\x1b[${scrollTop};${scrollBottom}r`);
        stream.write(`\x1b[${scrollTop};1H`);
        activeRegion = true;
        if (!exitHooked) {
          exitHooked = true;
          process.once('exit', cleanup);
        }
        drawFooter();
      } else {
        stream.write('\n' + rendered + '\n\n');
      }
    },
    section(title) {
      if (quiet) return;
      const line = renderSection(title, { color: useColor });
      if (isTTY && activeRegion) {
        stream.write(`\n${line}\n`);
        drawFooter();
      } else {
        stream.write(`\n${line}\n`);
      }
    },
    progress(opts) {
      if (quiet) return;
      lastProgress = opts;
      if (opts.detail !== undefined) lastInfo = opts.detail;
      if (isTTY && activeRegion) {
        drawFooter();
      } else {
        const line = renderProgressBar({ ...opts, color: useColor });
        stream.write(`  ${line}\n`);
      }
    },
    info(text) {
      if (quiet) return;
      lastInfo = String(text || '');
      if (isTTY && activeRegion) {
        drawFooter();
      } else if (lastInfo) {
        stream.write(`  ${paint(lastInfo, C.dim, useColor)}\n`);
      }
    },
    status(msg) {
      if (quiet) return;
      stream.write(`${msg}\n`);
      if (isTTY && activeRegion) drawFooter();
    },
    async finish() {
      cleanup();
    },
  };
}

/**
 * Create an Ink-powered TUI reporter on interactive TTYs (falling back to
 * createProgressReporter in non-TTY, CI, or --no-tui environments).
 */
async function createInkReporter({
  stream = process.stderr,
  stdin = process.stdin,
  quiet = false,
  noTui = false,
  color = undefined,
} = {}) {
  const canUseInk = Boolean(
    !quiet &&
    !noTui &&
    !process.env.CI &&
    stream &&
    stream.isTTY
  );

  if (canUseInk) {
    try {
      const { startInkSession } = await import('./tui.mjs');
      const noColor = color !== undefined ? !color : Boolean(process.env.NO_COLOR);
      return startInkSession({ stdout: stream, stdin, noColor });
    } catch {
      // Fall back cleanly if Ink cannot initialize in the current environment
    }
  }
  return createProgressReporter({ stream, quiet, color });
}

module.exports = {
  sanitizeTerminalText,
  shouldUseColor,
  formatDuration,
  formatTokens,
  formatSeverityBadge,
  formatFindingLines,
  renderBanner,
  renderProgressBar,
  renderSection,
  renderSummaryBox,
  createProgressReporter,
  createInkReporter,
};
