#!/usr/bin/env node
// Measure `--ai-review` on labelled skills. Makes one real Claude request per sample with your Claude Code sign-in.
// Usage: node scripts/ai-review-eval.mjs --malicious <dir> --benign <dir> [--limit 20] [--model <name>] [--out result.json]
// Takes --limit samples from each folder, in an order fixed by the hash of the name, so a second run picks the same ones.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { discoverSkills } from '../src/parser.mjs';
import { reviewSkills } from '../src/ai-review.mjs';

const args = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const limit = Number(opt('--limit', '20'));
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const rows = [];
for (const label of ['malicious', 'benign']) {
  const dir = opt(`--${label}`);
  if (!dir) continue;
  const names = fs.readdirSync(dir).sort((a, b) => (hash(a) < hash(b) ? -1 : 1)).slice(0, limit);
  // The first skill of a sample stands for it, so the number of requests is the number of samples.
  const samples = names.map(name => ({ name, skill: discoverSkills(path.join(dir, name))[0] })).filter(s => s.skill);
  const results = await reviewSkills(samples.map(s => s.skill), { model: opt('--model'), log: m => console.error(`${label}: ${m}`) });
  results.forEach((r, i) => rows.push({ label, name: samples[i].name, model: r.model, error: r.error || null, tokens: r.tokens || 0, findings: r.findings }));
  const done = results.filter(r => !r.error);
  const flagged = done.filter(r => r.findings.length).length;
  console.log(`${label}: ${flagged} of ${done.length} flagged (${done.length ? (100 * flagged / done.length).toFixed(1) : 0}%), ${results.length - done.length} failed`);
}
if (opt('--out')) fs.writeFileSync(opt('--out'), `${JSON.stringify({ measuredAt: new Date().toISOString(), rows }, null, 1)}\n`);
