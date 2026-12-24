#!/usr/bin/env node
// Entry point of the GitHub Action (action.yml): scan, write a job summary, annotate files, set outputs.
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { scanSkills } from '../src/index.mjs';
import { formatSarif, formatTerminalReport } from '../src/reporter.mjs';

const env = process.env;
const target = env.INPUT_PATH || '.';
const failOn = (env.INPUT_FAIL_ON || 'block').toLowerCase();
const MAX_ROWS = 50;

const cell = s => String(s).replace(/[\r\n]+/g, ' ').replace(/[\\|`<>\[\]]/g, c => `\\${c}`);
// Escapes from the workflow-command syntax, so text from a scanned file cannot start a command of its own.
const data = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const prop = s => data(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

export function formatSummary(report) {
  const icon = { PASS: '✅', WARN: '⚠️', BLOCK: '⛔' }[report.verdict];
  const c = report.summary.counts;
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const findings = report.findings.filter(f => !f.suppressed && f.severity in order).sort((a, b) => order[a.severity] - order[b.severity]);
  const lines = [
    `## ${icon} skill-gate: ${report.verdict} (${report.score}/100)`, '',
    '| Skills | Critical | High | Medium | Low | Listing tokens | Trigger collisions |',
    '| ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
    `| ${report.target.skillsCount} | ${c.CRITICAL} | ${c.HIGH} | ${c.MEDIUM} | ${c.LOW} | ${report.tokens.perTurnStartupAdded.toLocaleString('en-US')} | ${report.collisionsTotal} |`, ''
  ];
  if (findings.length) {
    lines.push('| Severity | Rule | Where | What |', '| :--- | :--- | :--- | :--- |');
    for (const f of findings.slice(0, MAX_ROWS)) lines.push(`| ${f.severity} | ${f.ruleId} | ${cell(f.path)}:${f.line} | ${cell(f.message)} |`);
    if (findings.length > MAX_ROWS) lines.push('', `${findings.length - MAX_ROWS} more finding(s) are in the job log.`);
    lines.push('', '`HIGH` means "review this line", not "malware". `CRITICAL` matches a known attack pattern.');
  }
  return `${lines.join('\n')}\n`;
}

if (!['block', 'warn', 'never'].includes(failOn)) {
  console.log(`::error::fail-on must be block, warn or never (got "${data(failOn)}")`);
  process.exit(3);
}
if (!fs.existsSync(target)) {
  console.log(`::error::path not found: ${data(target)}`);
  process.exit(3);
}
const report = await scanSkills({ targetPath: target, scope: 'project', customFleetDir: `${env.RUNNER_TEMP || '/tmp'}/skill-gate-no-fleet` });
if (report.target.skillsCount === 0) {
  console.log(`::error::no SKILL.md found under ${data(target)}. Nothing was scanned.`);
  process.exit(3);
}
report.target.source = target;
const prefix = target.replace(/^\.\/?/, '').replace(/\/+$/, '');
for (const f of report.findings) if (prefix) f.path = `${prefix}/${f.path}`;

// The log quotes scanned files, so workflow commands are switched off while it prints.
const token = randomUUID();
console.log(`::stop-commands::${token}\n${formatTerminalReport(report, { useColor: false })}\n::${token}::`);
for (const f of report.findings.filter(f => !f.suppressed && ['CRITICAL', 'HIGH'].includes(f.severity)).slice(0, 10)) {
  console.log(`::${f.severity === 'CRITICAL' ? 'error' : 'warning'} file=${prop(f.path)},line=${Math.max(1, f.line)},title=${prop(`skill-gate ${f.ruleId}`)}::${data(f.message)}`);
}
if (env.INPUT_SARIF_FILE) fs.writeFileSync(env.INPUT_SARIF_FILE, formatSarif(report));
if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, formatSummary(report));
if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `verdict=${report.verdict}\nscore=${report.score}\n`);
process.exitCode = report.verdict === 'BLOCK' && failOn !== 'never' ? 2 : report.verdict === 'WARN' && failOn === 'warn' ? 1 : 0;
