#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { verifyTask } = require('./verifier');

const HARBOR_DIR = path.join(__dirname, '..', 'harbor');

function loadPack(split = 'all') {
  const pack = JSON.parse(fs.readFileSync(path.join(HARBOR_DIR, 'pack.json'), 'utf8'));
  const dirs = split === 'train'
    ? pack.splits.train
    : split === 'holdout'
      ? pack.splits.holdout
      : [...pack.splits.train, ...pack.splits.holdout];
  return { pack, taskDirs: dirs.map(d => path.join(HARBOR_DIR, d)) };
}

function runGoldBenchmark(split = 'all') {
  const { pack, taskDirs } = loadPack(split);
  const results = [];

  for (const taskDir of taskDirs) {
    const goldDir = path.join(taskDir, 'gold');
    const exploitTestSource = fs.readFileSync(path.join(goldDir, 'exploit.test.js'), 'utf8');
    const patchedFiles = {};
    for (const f of fs.readdirSync(goldDir)) {
      if (f === 'exploit.test.js') continue;
      patchedFiles[f] = fs.readFileSync(path.join(goldDir, f), 'utf8');
    }
    results.push(verifyTask({ taskDir, exploitTestSource, patchedFiles }));
  }

  const passedCount = results.filter(r => r.passed).length;
  const passRate = results.length ? Number((passedCount / results.length).toFixed(4)) : 0;
  const avgScore = results.length
    ? Number((results.reduce((s, r) => s + r.score, 0) / results.length).toFixed(4))
    : 0;

  return {
    pack: pack.name,
    version: pack.version,
    split,
    total: results.length,
    passed: passedCount,
    passRate,
    avgScore,
    results,
  };
}

function formatMarkdown(report) {
  const lines = [
    `## Harbor Benchmark Report (${report.pack} · split: \`${report.split}\`)`,
    '',
    `- **Pass Rate:** ${(report.passRate * 100).toFixed(1)}% (${report.passed}/${report.total})`,
    `- **Avg Hitch Score:** ${report.avgScore}`,
    '',
    '| Task | Split | Category | Red | Integrity | Green | Diff Lines | Score |',
    '| :--- | :--- | :--- | :---: | :---: | :---: | ---: | ---: |',
  ];
  for (const r of report.results) {
    lines.push(
      `| \`${r.taskId}\` | ${r.split} | ${r.category} | ${r.gates.red.ok ? '✅' : '❌'} | ${r.gates.integrity.ok ? '✅' : '❌'} | ${r.gates.green.ok ? '✅' : '❌'} | ${r.diffLines} | ${r.score} |`
    );
  }
  return lines.join('\n') + '\n';
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const splitIdx = args.indexOf('--split');
  const split = splitIdx !== -1 && args[splitIdx + 1] ? args[splitIdx + 1] : 'all';
  const formatIdx = args.indexOf('--format');
  const format = formatIdx !== -1 && args[formatIdx + 1] ? args[formatIdx + 1] : 'markdown';

  const report = runGoldBenchmark(split);
  if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else {
    process.stdout.write(formatMarkdown(report));
  }
  process.exit(report.passed === report.total ? 0 : 1);
}

module.exports = { loadPack, runGoldBenchmark, formatMarkdown };
