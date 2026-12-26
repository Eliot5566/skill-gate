#!/usr/bin/env node
// Measure the security rules on labelled skills: how many malicious ones are caught, how many harmless ones are not.
// Nothing in the samples is executed. They are only read as text.
// Usage: node scripts/security-eval.mjs --malicious <dir> [--malicious <dir>] --benign <dir> [--jobs 4]
//          [--only <file with folder names>] [--details <json>]
// Each direct subfolder of a <dir> is one sample. See benchmarks/SECURITY-EVAL.md for the data sets and results.
import fs from 'node:fs';
import path from 'node:path';
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { discoverSkills } from '../src/discovery.mjs';
import { scanSkillSecurity } from '../src/security.mjs';

const RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

/** BLOCK, REVIEW or CLEAN from the security findings alone (token cost and trigger overlap are left out). */
function judge(dir) {
  const skills = discoverSkills(dir);
  if (!skills.length) return { result: 'NOT_A_SKILL', rules: [] };
  let top = 0;
  const rules = new Set();
  for (const skill of skills) {
    for (const f of scanSkillSecurity(skill, { honorIgnores: false })) {
      if (f.suppressed || RANK[f.severity] < RANK.MEDIUM) continue;
      top = Math.max(top, RANK[f.severity]);
      rules.add(`${f.ruleId}:${f.severity}`);
    }
  }
  return { result: top === 4 ? 'BLOCK' : top >= 2 ? 'REVIEW' : 'CLEAN', rules: [...rules] };
}

if (process.send) {
  process.on('message', ({ list }) => {
    const out = list.map(s => {
      try { return { ...s, ...judge(s.dir) }; } catch (err) { return { ...s, result: 'ERROR', rules: [], error: err.message }; }
    });
    process.send(out, () => process.exit(0));
  });
} else {
  const args = process.argv.slice(2);
  const all = name => args.flatMap((a, i) => (a === name ? [args[i + 1]] : []));
  const jobs = Number(all('--jobs')[0] ?? 4);
  const only = all('--only')[0] ? new Set(fs.readFileSync(all('--only')[0], 'utf8').split('\n').filter(Boolean)) : null;
  const samples = ['malicious', 'benign'].flatMap(label => all(`--${label}`).flatMap(dir =>
    fs.readdirSync(dir, { withFileTypes: true })
      .filter(e => e.isDirectory() && (!only || only.has(e.name)))
      .map(e => ({ label, name: e.name, dir: path.join(dir, e.name) }))));
  if (!samples.length) {
    console.error('Usage: node scripts/security-eval.mjs --malicious <dir> --benign <dir> [--jobs 4] [--only <file>] [--details <json>]');
    process.exit(3);
  }
  const parts = Array.from({ length: jobs }, (_, j) => samples.filter((_, i) => i % jobs === j));
  const results = (await Promise.all(parts.map(list => new Promise((resolve, reject) => {
    const child = fork(fileURLToPath(import.meta.url));
    child.on('message', resolve);
    child.on('error', reject);
    child.on('exit', code => { if (code) reject(new Error(`worker exited with ${code}`)); });
    child.send({ list });
  })))).flat();

  const pct = (n, d) => (d ? `${(100 * n / d).toFixed(1)}%` : 'n/a');
  for (const label of ['malicious', 'benign']) {
    const rows = results.filter(r => r.label === label);
    const n = v => rows.filter(r => r.result === v).length;
    const scanned = rows.length - n('NOT_A_SKILL') - n('ERROR');
    if (!rows.length) continue;
    console.log(`${label}: ${scanned} skills scanned (${n('NOT_A_SKILL')} without SKILL.md, ${n('ERROR')} errors)`);
    console.log(`  BLOCK ${n('BLOCK')} (${pct(n('BLOCK'), scanned)})   REVIEW ${n('REVIEW')} (${pct(n('REVIEW'), scanned)})   CLEAN ${n('CLEAN')} (${pct(n('CLEAN'), scanned)})`);
  }
  if (all('--details')[0]) fs.writeFileSync(all('--details')[0], JSON.stringify(results));
}
