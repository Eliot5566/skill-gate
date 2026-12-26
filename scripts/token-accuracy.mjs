#!/usr/bin/env node
// Compare the zero-dependency token estimator with tiktoken o200k_base on real skill repos.
// Usage: npm i --no-save tiktoken && node scripts/token-accuracy.mjs <dir with cloned repos>
import fs from 'node:fs';
import path from 'node:path';
import { discoverSkills } from '../src/discovery.mjs';
import { createTokenCounter, estimateTokens, measureSkillTokens, listingText } from '../src/tokens.mjs';

const reposDir = process.argv[2];
if (!reposDir || !fs.existsSync(reposDir)) {
  console.error('Usage: node scripts/token-accuracy.mjs <dir with cloned repos>');
  process.exit(3);
}
const exact = await createTokenCounter({ exact: true });
if (!exact.mode.startsWith('exact')) {
  console.error('tiktoken is not installed: npm i --no-save tiktoken');
  process.exit(3);
}

const MIN_CHARS = 40; // relative error is meaningless on a few words
const MAX_CHARS = 400000;
const errors = { description: [], body: [], reference: [], script: [] };
function sample(kind, text) {
  if (!text || text.length < MIN_CHARS || text.length > MAX_CHARS) return;
  const truth = exact.count(text);
  errors[kind].push(Math.abs(estimateTokens(text) - truth) / truth);
}
const pct = x => `${x >= 0 ? '+' : ''}${(x * 100).toFixed(1)}%`;

for (const repo of fs.readdirSync(reposDir).sort()) {
  const skills = discoverSkills(path.join(reposDir, repo));
  if (!skills.length) continue;
  const total = { l1: 0, l1Exact: 0, l2: 0, l2Exact: 0 };
  for (const s of skills) {
    const est = measureSkillTokens(s);
    const ref = measureSkillTokens(s, exact.count);
    total.l1 += est.l1AlwaysOn;
    total.l1Exact += ref.l1AlwaysOn;
    total.l2 += est.l2Body;
    total.l2Exact += ref.l2Body;
    sample('description', listingText(s));
    sample('body', s.body);
    for (const f of s.files) {
      if (f.isBinary || f.relPath === 'SKILL.md') continue;
      if (/\.md$/i.test(f.relPath)) sample('reference', f.text);
      else if (/\.(py|js|mjs|ts|sh)$/i.test(f.relPath)) sample('script', f.text);
    }
  }
  const l1 = total.l1Exact ? pct(total.l1 / total.l1Exact - 1) : 'n/a';
  console.log(`${repo.padEnd(46)} L1 ${l1.padStart(7)}   L2 ${pct(total.l2 / total.l2Exact - 1).padStart(7)}`);
}
console.log('\nMedian error per file:');
for (const [kind, list] of Object.entries(errors)) {
  if (!list.length) continue;
  list.sort((a, b) => a - b);
  console.log(`  ${kind.padEnd(12)} ${(list[list.length >> 1] * 100).toFixed(1)}%  (${list.length} files)`);
}
exact.dispose?.();
