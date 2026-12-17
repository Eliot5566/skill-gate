#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scanSkills, VERSION } from '../src/index.mjs';
import { formatTerminalReport, formatSarif, formatBadge } from '../src/reporter.mjs';
import { diffSkillTargets, formatDiffReport } from '../src/diff.mjs';
import { buildSkillsAddArgs, evaluateAddGate, executeSkillsAdd } from '../src/add.mjs';

function writeAndExit(text, code) {
  const payload = text.endsWith('\n') ? text : `${text}\n`;
  process.stdout.write(payload, () => {
    process.exit(code);
  });
}

function printHelp() {
  writeAndExit(`skill-gate v${VERSION} — Daily-Driver Gatekeeper for Agent Skills

Usage:
  npx @eliot5566/skill-gate <local-path | owner/repo> [options]
  npx @eliot5566/skill-gate add <local-path | owner/repo> [--skill <name>] [-g] [--dry-run] [--yes] [--force]
  npx @eliot5566/skill-gate diff <before-path> <after-path> [options]
  npx @eliot5566/skill-gate --local-only [options]

Options:
  --local-only          Audit all skills currently installed on this machine
  --fleet <dir>         Compare against a custom installed-skills directory
  --scope <all|global|project>
                        Local install paths to inspect (default: all)
  --dedup-by-name       Collapse multi-host mirror copies sharing frontmatter name
  --offline             Disable cloning remote GitHub repositories
  --exact               Use local tiktoken (o200k_base) when installed
  --json                Output machine-readable JSON
  --sarif               Output SARIF v2.1.0 for GitHub Security tab
  --badge               Output a Markdown shields.io badge for README.md
  --strict              Exit with code 2 on WARN (useful in CI)
  --skill <name>        (add) Install specific skill(s) selectively
  -g, --global          (add) Forward -g to npx skills add
  --dry-run             (add) Scan & preview npx skills add command without executing
  -y, --yes             (add) Proceed on WARN verdict
  --force               (add) Override BLOCK verdict (not recommended)
  -v, --version         Show version
  -h, --help            Show this help message

Exit codes:
  0  PASS   Clean scan / no regression
  1  WARN   Review recommended
  2  BLOCK  Critical security issue detected (or WARN with --strict)`, 0);
}

function parseArgs(argv) {
  const opts = {
    command: 'scan',
    positionals: [],
    selectedSkills: [],
    localOnly: false,
    fleet: null,
    scope: 'all',
    dedupByName: false,
    offline: false,
    exact: false,
    json: false,
    sarif: false,
    badge: false,
    strict: false,
    global: false,
    dryRun: false,
    yes: false,
    force: false,
    help: false,
    version: false
  };

  let idx = 0;
  if (argv[0] === 'add' || argv[0] === 'diff') {
    opts.command = argv[0];
    idx = 1;
  }

  for (let i = idx; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '-v' || a === '--version') opts.version = true;
    else if (a === '--local-only') opts.localOnly = true;
    else if (a === '--dedup-by-name') opts.dedupByName = true;
    else if (a === '--offline') opts.offline = true;
    else if (a === '--exact') opts.exact = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--sarif') opts.sarif = true;
    else if (a === '--badge') opts.badge = true;
    else if (a === '--strict') opts.strict = true;
    else if (a === '-g' || a === '--global') opts.global = true;
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '-y' || a === '--yes') opts.yes = true;
    else if (a === '--force') opts.force = true;
    else if (a === '--fleet') opts.fleet = argv[++i];
    else if (a === '--scope') opts.scope = argv[++i] || 'all';
    else if (a === '--skill') opts.selectedSkills.push(argv[++i]);
    else if (!a.startsWith('-')) opts.positionals.push(a);
  }
  return opts;
}

function isRemoteGitHubSlug(target) {
  return /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(target) && !fs.existsSync(target);
}

function cloneShallow(repoSlug) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-'));
  const url = `https://github.com/${repoSlug}.git`;
  execFileSync('git', ['clone', '--depth', '1', '--quiet', url, tmpDir], {
    stdio: 'pipe'
  });
  return tmpDir;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.version) return writeAndExit(VERSION, 0);
  if (opts.help) return printHelp();

  // Subcommand: diff <before> <after>
  if (opts.command === 'diff') {
    if (opts.positionals.length < 2) {
      process.stderr.write('Usage: skill-gate diff <before-path> <after-path> [options]\n');
      process.exit(1);
    }
    const [beforePath, afterPath] = opts.positionals;
    const diff = await diffSkillTargets({
      beforePath,
      afterPath,
      customFleetDir: opts.fleet,
      dedupByName: opts.dedupByName,
      exact: opts.exact,
      strict: opts.strict
    });
    return writeAndExit(opts.json ? JSON.stringify(diff, null, 2) : formatDiffReport(diff), diff.exitCode);
  }

  const target = opts.positionals[0] || null;
  if (!target && !opts.localOnly) {
    printHelp();
    process.exit(1);
  }

  let scanTarget = target;
  let cleanupDir = null;

  try {
    if (!opts.localOnly && scanTarget && isRemoteGitHubSlug(scanTarget)) {
      if (opts.offline) {
        process.stderr.write(`Error: "${scanTarget}" does not exist locally and --offline is set.\n`);
        process.exit(1);
      }
      cleanupDir = cloneShallow(scanTarget);
      scanTarget = cleanupDir;
    }

    const report = await scanSkills({
      targetPath: scanTarget,
      localOnly: opts.localOnly,
      scope: opts.scope,
      customFleetDir: opts.fleet,
      strict: opts.strict,
      exact: opts.exact,
      dedupByName: opts.dedupByName
    });

    if (cleanupDir && target) {
      report.target.source = target;
    }

    // Subcommand: add <source> (daily-driver gatekeeper wrapper)
    if (opts.command === 'add') {
      const gate = evaluateAddGate(report, { force: opts.force, yes: opts.yes });
      const npxArgs = buildSkillsAddArgs({
        source: target,
        selectedSkills: opts.selectedSkills,
        global: opts.global,
        yes: opts.yes
      });
      const cmdPreview = `npx ${npxArgs.join(' ')}`;

      if (opts.json) {
        return writeAndExit(JSON.stringify({ gate, command: cmdPreview, report }, null, 2), gate.allowed ? 0 : gate.exitCode);
      }

      let text = formatTerminalReport(report) + '\n\n';
      text += `GATE: ${gate.allowed ? 'ALLOWED' : 'DENIED'} — ${gate.reason}\n`;
      if (gate.allowed) {
        if (opts.dryRun) {
          text += `DRY-RUN: would execute → ${cmdPreview}`;
          return writeAndExit(text, 0);
        }
        process.stdout.write(text + `Executing → ${cmdPreview}\n\n`, () => {
          const code = executeSkillsAdd(npxArgs);
          process.exit(code);
        });
        return;
      }
      return writeAndExit(text, gate.exitCode);
    }

    // Default command: scan
    let output;
    if (opts.json) output = JSON.stringify(report, null, 2);
    else if (opts.sarif) output = formatSarif(report);
    else if (opts.badge) output = formatBadge(report);
    else output = formatTerminalReport(report);

    writeAndExit(output, report.exitCode);
  } catch (err) {
    process.stderr.write(`skill-gate error: ${err.message}\n`);
    process.exit(1);
  } finally {
    if (cleanupDir) {
      try {
        fs.rmSync(cleanupDir, { recursive: true, force: true });
      } catch {
        // ignore cleanup failure
      }
    }
  }
}

main();
