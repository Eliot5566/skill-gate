#!/usr/bin/env node
// Pick candidate repos for the leaderboard: public GitHub repos whose name, description or topics mention "skill",
// ordered by stars. Repos without any SKILL.md are dropped later, by run-benchmark.mjs.
// Usage: node scripts/pick-benchmark-repos.mjs [--limit 170] [--out benchmarks/candidates.json]
// Needs the GitHub CLI (`gh`), signed in: the search API allows about 30 requests a minute.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const limit = Number(opt('--limit', '170'));
const outPath = opt('--out', path.join(root, 'benchmarks', 'candidates.json'));

const QUERIES = [
  'topic:agent-skills', 'topic:claude-skills', 'topic:claude-code-skills', 'topic:codex-skills', 'topic:skill-md',
  'skills claude in:name,description', 'agent skills in:name,description', 'skill codex in:name,description',
  'skill coding agent in:name,description'
];
// Left out on purpose, with the reason.
const EXCLUDE = new Map([
  ['NVIDIA/SkillSpector', 'a skill scanner: its SKILL.md files are deliberately malicious test fixtures']
]);
const found = new Map();
for (const q of QUERIES) {
  const out = execFileSync('gh', ['api', '-X', 'GET', 'search/repositories', '-f', `q=${q} stars:>1000 fork:false archived:false`,
    '-f', 'sort=stars', '-f', 'per_page=100'], { maxBuffer: 64 * 1024 * 1024 });
  for (const r of JSON.parse(out).items) {
    if (EXCLUDE.has(r.full_name)) continue;
    if (!/skill/i.test([r.name, r.description, ...(r.topics || [])].join(' '))) continue;
    found.set(r.full_name, { repo: r.full_name, stars: r.stargazers_count });
  }
}
const picked = [...found.values()].sort((a, b) => b.stars - a.stars).slice(0, limit);
fs.writeFileSync(outPath, `${JSON.stringify(picked, null, 1)}\n`);
console.error(`${found.size} matching repos, kept the ${picked.length} with the most stars (down to ${picked.at(-1)?.stars}).`);
