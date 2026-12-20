'use strict';

/**
 * Zero-dependency terminal formatter for LLM Markdown output.
 * Strips raw `#`, `**`, backticks, fenced ``` blocks, and `|---|---|` pipe tables,
 * rendering clean aligned columns, bullets, and ANSI styling (respecting NO_COLOR).
 */

const ANSI = {
  reset: '\x1b[0m',
  bold:  '\x1b[1m',
  dim:   '\x1b[2m',
  cyan:  '\x1b[36m',
};

function stripAnsi(str) {
  return String(str || '').replace(/\x1b\[[0-9;]*m/g, '');
}

function formatInline(line, useColor) {
  const codeSpans = [];
  // 1. Protect inline `code` spans first so globs like `**/*.js` are never mangled
  let out = String(line || '').replace(/`([^`]+)`/g, (_m, inner) => {
    const token = `\x00CODE_${codeSpans.length}\x00`;
    codeSpans.push(useColor ? `${ANSI.cyan}${inner}${ANSI.reset}` : inner);
    return token;
  });

  // 2. Markdown links [label](url)
  out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_m, label, url) =>
    label === url ? label : `${label} (${url})`
  );

  // 3. Bold **text** or __text__ (preserve file globs like **/*.js by requiring non-slash start)
  out = out.replace(/\*\*(?!\/)([^*]+?)\*\*/g, (_m, inner) =>
    useColor ? `${ANSI.bold}${inner}${ANSI.reset}` : inner
  );
  out = out.replace(/__([^_]+?)__/g, (_m, inner) =>
    useColor ? `${ANSI.bold}${inner}${ANSI.reset}` : inner
  );

  // 4. Restore protected inline code spans
  out = out.replace(/\x00CODE_(\d+)\x00/g, (_m, idx) => codeSpans[Number(idx)] || '');
  return out;
}

function isTableSeparator(line) {
  return /^\s*\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)+\s*\|?\s*$/.test(line);
}

function parseTableRow(line) {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map(c => c.trim());
}

function renderTable(tableLines, useColor) {
  const rows = [];
  let hasHeader = false;
  for (let i = 0; i < tableLines.length; i++) {
    if (isTableSeparator(tableLines[i])) {
      if (i === 1) hasHeader = true;
      continue;
    }
    rows.push(parseTableRow(tableLines[i]));
  }
  if (rows.length === 0) return [];

  const colCount = Math.max(...rows.map(r => r.length));
  const formattedCells = rows.map(r =>
    Array.from({ length: colCount }, (_, c) => formatInline(r[c] || '', useColor))
  );
  const widths = Array.from({ length: colCount }, (_, c) =>
    Math.min(52, Math.max(1, ...formattedCells.map(r => stripAnsi(r[c]).length)))
  );

  const out = [];
  for (let r = 0; r < formattedCells.length; r++) {
    const padded = formattedCells[r].map((cell, c) => {
      const visibleLen = stripAnsi(cell).length;
      const pad = Math.max(0, widths[c] - visibleLen);
      const text = r === 0 && hasHeader && useColor ? `${ANSI.bold}${cell}${ANSI.reset}` : cell;
      return text + ' '.repeat(pad);
    });
    out.push('  ' + padded.join('   ').trimEnd());
    if (r === 0 && hasHeader) {
      const rule = widths.map(w => '─'.repeat(w)).join('   ');
      out.push(useColor ? `  ${ANSI.dim}${rule}${ANSI.reset}` : `  ${rule}`);
    }
  }
  return out;
}

/**
 * Format a Markdown string into clean terminal prose.
 *
 * @param {string} markdown
 * @param {object} [opts]
 * @param {boolean} [opts.color] - defaults to TTY && !NO_COLOR
 * @returns {string}
 */
function formatMarkdownForTerminal(markdown, opts = {}) {
  if (!markdown) return '';
  const useColor = opts.color !== undefined
    ? Boolean(opts.color)
    : Boolean(process.stdout.isTTY && !process.env.NO_COLOR);

  const rawLines = String(markdown).replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let inCodeBlock = false;
  let i = 0;

  while (i < rawLines.length) {
    const line = rawLines[i];

    // Fenced code blocks ```lang ... ```
    if (/^\s*```/.test(line)) {
      inCodeBlock = !inCodeBlock;
      i++;
      continue;
    }

    if (inCodeBlock) {
      const gutter = useColor ? `${ANSI.dim}│${ANSI.reset}` : '│';
      out.push(`    ${gutter} ${line}`);
      i++;
      continue;
    }

    // Markdown pipe tables
    if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < rawLines.length && /^\s*\|.*\|\s*$/.test(rawLines[i + 1])) {
      const tableBuf = [];
      while (i < rawLines.length && /^\s*\|.*\|\s*$/.test(rawLines[i])) {
        tableBuf.push(rawLines[i]);
        i++;
      }
      out.push(...renderTable(tableBuf, useColor));
      continue;
    }

    // Horizontal rules
    if (/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(line)) {
      const hr = '  ' + '─'.repeat(48);
      out.push(useColor ? `${ANSI.dim}${hr}${ANSI.reset}` : hr);
      i++;
      continue;
    }

    // ATX Headings (# .. ####)
    const headingMatch = line.match(/^\s*(#{1,6})\s+(.+?)\s*$/);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const cleanTitle = formatInline(headingMatch[2].replace(/\*\*/g, ''), false);
      if (out.length > 0 && out[out.length - 1] !== '') out.push('');
      if (useColor) {
        const prefix = level <= 2 ? `${ANSI.bold}${ANSI.cyan}` : ANSI.bold;
        out.push(`${prefix}${cleanTitle}${ANSI.reset}`);
      } else {
        out.push(cleanTitle.toUpperCase());
      }
      i++;
      continue;
    }

    // Blockquotes
    const quoteMatch = line.match(/^\s*>\s?(.*)$/);
    if (quoteMatch) {
      const bar = useColor ? `${ANSI.dim}▎${ANSI.reset}` : '▎';
      out.push(`  ${bar} ${formatInline(quoteMatch[1], useColor)}`);
      i++;
      continue;
    }

    // Unordered bullets (- or *)
    const bulletMatch = line.match(/^(\s*)[-*]\s+(.+)$/);
    if (bulletMatch) {
      const indent = '  ' + ' '.repeat(Math.min(8, bulletMatch[1].length));
      out.push(`${indent}• ${formatInline(bulletMatch[2], useColor)}`);
      i++;
      continue;
    }

    out.push(formatInline(line, useColor));
    i++;
  }

  return out
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim() + '\n';
}

module.exports = { formatMarkdownForTerminal, stripAnsi };
