#!/usr/bin/env node
// Measure `--ai-review` on labelled skills. Makes one real Claude request per sample with your Claude Code sign-in.
// Usage: node scripts/ai-review-eval.mjs --malicious <dir> --benign <dir> [--limit 20] [--model <name>] [--out result.json]
// --pack <file.gz> stores the chosen samples instead of reviewing them; --samples <file.gz> reviews a stored set, so the
// attack samples never have to be unpacked on the machine that has the Claude sign-in.
// Takes --limit samples from each folder, in an order fixed by the hash of the name, so a second run picks the same ones.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { discoverSkills } from '../src/discovery.mjs';
import { reviewSkills } from '../src/ai-review.mjs';

const args = process.argv.slice(2);
const opt = (name, fallback = null) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const limit = Number(opt('--limit', '20'));
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const rows = [];

/** A sample is everything in its folder, so a pack of several skills is reviewed as a whole. */
function loadFolder(dir) {
  return fs.readdirSync(dir).sort((a, b) => (hash(a) < hash(b) ? -1 : 1)).slice(0, limit).map(name => {
    const skills = discoverSkills(path.join(dir, name));
    return { name, files: skills.flatMap(s => s.files.map(f => ({ relPath: s.relDir === '.' ? f.relPath : `${s.relDir}/${f.relPath}`, text: f.text, isBinary: f.isBinary }))) };
  }).filter(s => s.files.length);
}

const packed = opt('--samples') ? JSON.parse(zlib.gunzipSync(fs.readFileSync(opt('--samples')))) : null;
if (opt('--pack')) {
  const out = Object.fromEntries(['malicious', 'benign'].map(l => [l, opt(`--${l}`) ? loadFolder(opt(`--${l}`)) : []]));
  fs.writeFileSync(opt('--pack'), zlib.gzipSync(JSON.stringify(out)));
  process.exit(0);
}
for (const label of ['malicious', 'benign']) {
  const dir = opt(`--${label}`);
  if (!dir && !packed) continue;
  const samples = (packed ? packed[label] : loadFolder(dir)).map(({ name, files }) => ({ name, skill: { name, files } }));
  const results = await reviewSkills(samples.map(s => s.skill), { model: opt('--model'), log: m => console.error(`${label}: ${m}`) });
  results.forEach((r, i) => rows.push({ label, name: samples[i].name, model: r.model, error: r.error || null, tokens: r.tokens || 0, tooLarge: r.tooLarge.length, findings: r.findings }));
  const done = results.filter(r => !r.error);
  const flagged = done.filter(r => r.findings.length).length;
  console.log(`${label}: ${flagged} of ${done.length} flagged (${done.length ? (100 * flagged / done.length).toFixed(1) : 0}%), ${results.length - done.length} failed`);
}
if (opt('--out')) fs.writeFileSync(opt('--out'), `${JSON.stringify({ measuredAt: new Date().toISOString(), rows }, null, 1)}\n`);
