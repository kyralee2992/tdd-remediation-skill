import React from 'react';
import { Box, Text, Static, render } from 'ink';

const h = React.createElement;

function sanitizeTerminalText(str) {
  return String(str || '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')
    .replace(/\x1b[@-Z\\-_]/g, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}

function buildBarString(current, total, width = 24) {
  const safeTotal = Math.max(1, Number(total) || 1);
  const safeCurrent = Math.max(0, Math.min(safeTotal, Number(current) || 0));
  const ratio = safeCurrent / safeTotal;
  const pct = Math.round(ratio * 100);
  const filled = Math.round(ratio * width);
  const empty = Math.max(0, width - filled);
  return {
    filledStr: '█'.repeat(filled),
    emptyStr: '░'.repeat(empty),
    pctStr: `${String(pct).padStart(3, ' ')}%`,
    countStr: `(${safeCurrent}/${safeTotal})`,
    done: pct === 100,
  };
}

export function AuditApp({ banner, progress, info, logs, noColor = false }) {
  const c = (color) => (noColor ? undefined : color);
  const bar = progress
    ? buildBarString(progress.current, progress.total, progress.width || 24)
    : buildBarString(0, 1, 24);

  const fieldRows = (banner?.fields || []).map((row, idx) => {
    if (!Array.isArray(row)) {
      return h(Text, { key: idx, dimColor: true }, String(row));
    }
    const text = row
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) => `${k}: ${v}`)
      .join('  ·  ');
    return h(Text, { key: idx, dimColor: true }, text);
  });

  const headerBox = banner
    ? h(
        Box,
        {
          borderStyle: 'round',
          borderColor: c('cyan'),
          paddingX: 1,
          flexDirection: 'column',
          marginBottom: 1,
        },
        h(
          Box,
          { gap: 2 },
          h(Text, { bold: true, color: c('cyan') }, banner.title || 'TDD-AUDIT'),
          banner.version ? h(Text, { dimColor: true }, `v${banner.version}`) : null,
          banner.subtitle ? h(Text, { dimColor: true }, `· ${banner.subtitle}`) : null
        ),
        ...fieldRows
      )
    : null;

  const progressBox = h(
    Box,
    {
      borderStyle: 'single',
      borderColor: c(bar.done ? 'green' : 'gray'),
      paddingX: 1,
      flexDirection: 'column',
      marginTop: 1,
    },
    h(
      Box,
      { gap: 1 },
      h(
        Text,
        null,
        '[',
        h(Text, { color: c(bar.done ? 'green' : 'cyan') }, bar.filledStr),
        h(Text, { dimColor: true }, bar.emptyStr),
        ']'
      ),
      h(Text, { bold: true }, bar.pctStr),
      h(Text, { dimColor: true }, bar.countStr),
      progress?.label ? h(Text, { bold: true }, progress.label) : null
    ),
    info ? h(Text, { dimColor: true, wrap: 'truncate-end' }, sanitizeTerminalText(info)) : h(Text, { dimColor: true }, 'Ready')
  );

  return h(
    Box,
    { flexDirection: 'column' },
    h(Static, { items: logs }, (item) =>
      h(Box, { key: item.id }, h(Text, null, sanitizeTerminalText(item.text)))
    ),
    headerBox,
    progressBox
  );
}

export function startInkSession({ stdout = process.stderr, stdin = process.stdin, noColor = Boolean(process.env.NO_COLOR) } = {}) {
  let state = {
    banner: null,
    progress: null,
    info: '',
    logs: [],
  };
  let logSeq = 0;

  const instance = render(
    h(AuditApp, { ...state, noColor }),
    { stdout, stdin, patchConsole: false }
  );

  const rerender = () => {
    instance.rerender(h(AuditApp, { ...state, noColor }));
  };

  return {
    banner(opts) {
      state = { ...state, banner: opts };
      rerender();
    },
    section(title) {
      state = {
        ...state,
        logs: [...state.logs, { id: ++logSeq, text: `\n── ${title} ──────────────────────────────` }],
      };
      rerender();
    },
    progress(opts) {
      state = {
        ...state,
        progress: opts,
        info: opts.detail !== undefined ? String(opts.detail) : state.info,
      };
      rerender();
    },
    info(text) {
      state = { ...state, info: String(text || '') };
      rerender();
    },
    status(msg) {
      state = {
        ...state,
        logs: [...state.logs, { id: ++logSeq, text: String(msg) }],
      };
      rerender();
    },
    async finish() {
      instance.unmount();
      try { await instance.waitUntilExit(); } catch { /* ignore */ }
    },
  };
}
