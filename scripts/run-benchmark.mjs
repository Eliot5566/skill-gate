#!/usr/bin/env node
// Scan the candidate repos and write benchmarks/leaderboard.json with the first --top repos that contain a SKILL.md.
// Usage: node scripts/run-benchmark.mjs [--top 100] [--jobs 6] [--candidates <json>] [--out <json>] [--reports-dir <dir>] [--repos-dir <dir>]
// Zero dependencies: downloads as the CLI does, with the system git, and deletes each clone after its scan.
// --repos-dir keeps the clones and reuses them, to compare two scanner versions on the same commits.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { VERSION } from '../src/index.mjs';
import { fetchRepo } from '../src/source.mjs';
import { safeEvidence } from '../src/reporter.mjs';

const run = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'skill-gate.mjs');
const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const top = Number(opt('--top', '100'));
const jobs = Number(opt('--jobs', '6'));
const outPath = opt('--out', path.join(root, 'benchmarks', 'leaderboard.json'));
const reportsDir = opt('--reports-dir', null);
const reposDir = opt('--repos-dir', null);
const candidates = JSON.parse(fs.readFileSync(opt('--candidates', path.join(root, 'benchmarks', 'candidates.json')), 'utf8'));
for (const d of [reportsDir, reposDir]) if (d) fs.mkdirSync(d, { recursive: true });

process.env.GIT_LFS_SKIP_SMUDGE = '1'; // large files are not text
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-bench-'));
// Compare against an empty fleet so results do not depend on skills installed on this machine.
const emptyFleet = path.join(work, 'empty-fleet');
fs.mkdirSync(emptyFleet);

async function scan({ repo, stars }) {
  const dir = path.join(reposDir || work, repo.replace('/', '__'));
  try {
    if (!fs.existsSync(path.join(dir, '.git'))) {
      fs.mkdirSync(dir, { recursive: true });
      await fetchRepo({ slug: repo }, dir);
    }
    const commit = (await run('git', ['-C', dir, 'rev-parse', 'HEAD'])).stdout.trim();
    // The CLI exits 1/2 on WARN/BLOCK, which execFile reports as an error that still carries stdout.
    const res = await run(process.execPath, [cli, dir, '--offline', '--fleet', emptyFleet, '--json'],
      { maxBuffer: 512 * 1024 * 1024, timeout: 240_000 }).catch(e => e);
    if (res.code === 3) return { repo, skip: 'no SKILL.md' };
    if (!res.stdout) return { repo, skip: `scan failed: ${res.message}` };
    const json = JSON.parse(res.stdout);
    if (reportsDir) fs.writeFileSync(path.join(reportsDir, `${repo.replace('/', '__')}.json`), res.stdout);
    const counts = json.summary.counts;
    return {
      repo, stars, commit,
      skillsCount: json.target.skillsCount,
      verdict: json.verdict,
      score: json.score,
      counts,
      l1StartupTokens: json.tokens.perTurnStartupAdded,
      listingChars: json.tokens.listing.charsAdded,
      l2MaxBody: json.tokens.maxActivationBody,
      l3MaxRef: json.tokens.maxReferenceFile,
      dataBloatCount: json.tokens.dataBloatWarnings.length,
      collisionCount: json.collisionsTotal,
      // Enough to check every BLOCK by hand, and to link it on the leaderboard.
      critical: json.findings.filter(f => f.severity === 'CRITICAL').slice(0, 5).map(f => ({ rule: f.ruleId, path: f.path, line: f.line, message: f.message, evidence: safeEvidence(f.evidence) }))
    };
  } catch (err) {
    return { repo, skip: String(err.message).split('\n')[0] };
  } finally {
    if (!reposDir) fs.rmSync(dir, { recursive: true, force: true });
  }
}

const results = new Array(candidates.length);
let next = 0;
await Promise.all(Array.from({ length: jobs }, async () => {
  while (next < candidates.length) {
    const i = next++;
    const r = results[i] = await scan(candidates[i]);
    console.error(r.skip ? `${r.repo}: skipped (${r.skip})` : `${r.repo}: ${r.verdict} ${r.score} C${r.counts.CRITICAL} H${r.counts.HIGH}`);
  }
}));
fs.rmSync(work, { recursive: true, force: true });

const failed = results.filter(r => r.skip && r.skip !== 'no SKILL.md');
const rows = results.filter(r => !r.skip).slice(0, top);
fs.writeFileSync(outPath, `${JSON.stringify({ scannedAt: new Date().toISOString().slice(0, 10), version: VERSION, rows }, null, 1)}\n`);
console.error(`\nWrote ${rows.length} rows. ${failed.length} repo(s) could not be scanned${failed.length ? `: ${failed.map(r => r.repo).join(', ')}` : ''}.`);
