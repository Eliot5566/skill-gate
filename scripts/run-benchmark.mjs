#!/usr/bin/env node
// Re-scan the benchmark repos and rewrite benchmarks/skill-gate-benchmark-v02.json.
// Usage: node scripts/run-benchmark.mjs [--repos-dir <dir with pre-cloned owner__repo folders>] [--out <path>]
// Zero dependencies: shallow-clones with the system git when a repo is not pre-cloned.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const cli = path.join(root, 'bin', 'skill-gate.mjs');

const args = process.argv.slice(2);
const opt = name => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
const outPath = opt('--out') || path.join(root, 'benchmarks', 'skill-gate-benchmark-v02.json');
const reposDir = opt('--repos-dir') || fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-bench-'));

const existing = fs.existsSync(outPath) ? JSON.parse(fs.readFileSync(outPath, 'utf8')) : [];
const repos = existing.length ? existing.map(r => r.repo) : [
  'obsidianmd/obsidian-skills', 'mattpocock/skills', 'vercel-labs/agent-skills',
  'cloudflare/security-audit-skill', 'zarazhangrui/frontend-slides', 'mvanhorn/last30days-skill',
  'BagelHole/devops-security-agent-skills', 'anthropics/skills', 'obra/superpowers', 'pbakaus/impeccable'
];

// Benchmark against an empty fleet so results do not depend on skills installed on this machine.
const emptyFleet = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-empty-fleet-'));

const rows = [];
for (const repo of repos) {
  const dir = path.join(reposDir, repo.replace('/', '__'));
  if (!fs.existsSync(dir)) {
    execFileSync('git', ['clone', '--depth', '1', '--quiet', `https://github.com/${repo}.git`, dir], { stdio: 'pipe' });
  }
  const out = spawnSync(process.execPath, [cli, dir, '--offline', '--fleet', emptyFleet, '--json'], { maxBuffer: 256 * 1024 * 1024 }).stdout;
  const json = JSON.parse(out.toString('utf8'));
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of json.findings) if (!f.suppressed) counts[f.severity] = (counts[f.severity] || 0) + 1;
  rows.push({
    repo,
    skillsCount: json.target.skillsCount,
    collapsedMirrors: json.target.collapsedMirrors || 0,
    verdict: json.verdict,
    score: json.score,
    counts,
    l1StartupTokens: json.tokens.perTurnStartupAdded,
    l2MaxBody: json.tokens.maxActivationBody,
    l3MaxRef: json.tokens.maxReferenceFile,
    dataBloatCount: (json.tokens.dataBloatWarnings || []).length,
    collisionCount: json.collisionsTotal ?? json.collisions.filter(c => c.level !== 'INFO').length,
    highCollisionCount: json.highCollisionsTotal ?? json.collisions.filter(c => c.level === 'HIGH').length,
    greedyCount: (json.greedyWarnings || []).length,
    stdoutBytes: out.length, // full --json payload; verifies the async stdout drain past 64KB
    scanMs: json.durationMs
  });
  console.error(`${repo.padEnd(40)} ${json.verdict.padEnd(5)} ${String(json.score).padStart(3)}  C${counts.CRITICAL} H${counts.HIGH}`);
}

fs.rmSync(emptyFleet, { recursive: true, force: true });
fs.writeFileSync(outPath, `${JSON.stringify(rows, null, 2)}\n`);
console.error(`\nWrote ${rows.length} rows to ${path.relative(process.cwd(), outPath)}`);
