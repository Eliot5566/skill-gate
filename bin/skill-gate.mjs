#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scanSkills, VERSION } from '../src/index.mjs';
import { formatTerminalReport, formatSarif, formatBadge } from '../src/reporter.mjs';
import { diffSkillTargets, formatDiffReport } from '../src/diff.mjs';
import { buildSkillsAddArgs, evaluateAddGate, executeSkillsAdd } from '../src/add.mjs';
import { runDemo, formatDemo } from '../src/demo.mjs';
import { measureSkills, formatMeasure } from '../src/measure.mjs';
import { reviewSkills, applyAiReview } from '../src/ai-review.mjs';
import { discoverSkills } from '../src/parser.mjs';
import { shouldShowStarHint, formatStarHint } from '../src/star.mjs';

/** Writes the GitHub star line to stderr (see src/star.mjs for when it is skipped), then calls done. */
function printStarHint(done) {
  if (!shouldShowStarHint()) return done();
  const useColor = !process.env.NO_COLOR;
  process.stderr.write(`\n${formatStarHint({ useColor })}\n`, done);
}

function writeAndExit(text, code, { starHint = false } = {}) {
  const payload = text.endsWith('\n') ? text : `${text}\n`;
  process.stdout.write(payload, () => {
    if (starHint) printStarHint(() => process.exit(code));
    else process.exit(code);
  });
}

function printHelp() {
  writeAndExit(`skill-gate v${VERSION} — Daily-Driver Gatekeeper for Agent Skills

Try it first (10 seconds, no network, nothing installed):
  npx @eliot5566/skill-gate demo

Usage:
  npx @eliot5566/skill-gate <local-path | owner/repo | github URL> [options]
  npx @eliot5566/skill-gate add <local-path | owner/repo> [--skill <name>] [--agent <name>] [-g] [--dry-run] [--yes] [--force]
  npx @eliot5566/skill-gate diff <before-path> <after-path> [options]
  npx @eliot5566/skill-gate measure <local-path | owner/repo> [--skill <name>] [--live [--task "<prompt>"]]
  npx @eliot5566/skill-gate --local-only [options]
  npx @eliot5566/skill-gate demo

Examples:
  npx @eliot5566/skill-gate anthropics/skills        Scan a GitHub repo (needs git)
  npx @eliot5566/skill-gate ./my-skills              Scan a local folder
  npx @eliot5566/skill-gate add owner/repo -g        Scan, then install only if safe

Options:
  --local-only          Audit installed skills: the skills folders of .claude, .agents, .codex, .cursor and .gemini,
                        in your home folder and from here up to the repo root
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
  -s, --skill <name>    (add) Install specific skill(s) selectively; repeat it for more (owner/repo@name also works)
  -a, --agent <name>    (add) Forward --agent to npx skills add; repeat it for more
  --copy                (add) Forward --copy to npx skills add
  --ai-review           Also have your own Claude Code read each skill for harm that has no pattern to match. Sends the
                        skill's text to Claude and uses your quota: one request per skill. Off by default.
  --ai-max <n>          (--ai-review) Most skills to review in one run (default: 10)
  --live                (measure) Ask Claude itself: makes real requests with your Claude Code sign-in
  --task "<prompt>"     (measure --live) Also run this task with and without the skill
  --runs <n>            (measure --live) Runs of the task on each side (default: 3)
  --model <name>        (measure --live, --ai-review) Model to use
  --out <file>          (measure) Save every number as JSON, so others can check it
  -g, --global          (add) Forward -g to npx skills add
  --dry-run             (add) Scan & preview npx skills add command without executing
  -y, --yes             (add) Proceed on WARN verdict
  --force               (add) Override BLOCK verdict (not recommended)
  -v, --version         Show version
  -h, --help            Show this help message

Environment:
  SKILL_GATE_NO_STAR=1  Hide the one-line GitHub link printed after a report (it is never printed
                        with --json/--sarif/--badge, when stderr is not a terminal, or when CI is set)

Exit codes:
  0  PASS   Clean scan / no regression
  1  WARN   Review recommended (add installs only with --yes)
  2  BLOCK  Critical security issue detected (or WARN with --strict)
  3  ERROR  Nothing scanned: bad path/URL, clone failure, or no SKILL.md found`, 0);
}

function parseArgs(argv) {
  const opts = {
    command: 'scan',
    positionals: [],
    selectedSkills: [],
    agents: [],
    copy: false,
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
    version: false,
    live: false,
    aiReview: false,
    aiMax: 10,
    task: null,
    runs: 3,
    model: null,
    out: null
  };

  let idx = 0;
  if (argv[0] === 'add' || argv[0] === 'diff' || argv[0] === 'demo' || argv[0] === 'measure') {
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
    else if (a === '--copy') opts.copy = true;
    else if (a === '--live') opts.live = true;
    else if (a === '--ai-review') opts.aiReview = true;
    else if (a === '--ai-max') {
      const value = argv[++i];
      if (!/^[1-9]\d{0,3}$/.test(value || '')) throw new UsageError('--ai-max must be a number from 1 to 9999.');
      opts.aiMax = Number(value);
    }
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '-y' || a === '--yes') opts.yes = true;
    else if (a === '--force') opts.force = true;
    else if (['--task', '--runs', '--model', '--out'].includes(a)) {
      const value = argv[++i];
      if (value === undefined) throw new UsageError(`${a} needs a value.`);
      if (a === '--runs' && !/^([1-9]|1\d|20)$/.test(value)) throw new UsageError('--runs must be a number from 1 to 20.');
      if (a === '--model' && !/^[\w.:[\]-]+$/.test(value)) throw new UsageError(`--model has characters that are not allowed: "${value}"`);
      opts[a.slice(2)] = a === '--runs' ? Number(value) : value;
    } else if (['--fleet', '--scope', '--skill', '-s', '--agent', '-a'].includes(a)) {
      const value = argv[++i];
      if (value === undefined || value.startsWith('-')) {
        throw new UsageError(`${a} needs a value, e.g. ${a} ${{ '--scope': 'global', '--fleet': './skills', '--agent': 'claude-code', '-a': 'claude-code' }[a] || 'my-skill'}`);
      }
      if (a === '--fleet') opts.fleet = value;
      else if (a === '--scope') {
        if (!['all', 'global', 'project'].includes(value)) throw new UsageError(`--scope must be all, global or project (got "${value}")`);
        opts.scope = value;
      } else if (a === '--agent' || a === '-a') opts.agents.push(value);
      else opts.selectedSkills.push(value);
    } else if (a.startsWith('-') && a !== '-') {
      const guess = suggestOption(a);
      throw new UsageError(`unknown option ${a}${guess ? ` (did you mean ${guess}?)` : ''}. Run with --help to see all options.`);
    } else opts.positionals.push(a);
  }
  if (opts.aiReview && (opts.localOnly || !['scan', 'add'].includes(opts.command))) {
    throw new UsageError('--ai-review works when you scan or add a repo or folder. To review an installed skill, pass its folder.');
  }
  if (opts.aiReview && opts.offline) throw new UsageError('--ai-review sends the skill text to Claude, so it cannot run with --offline.');
  if (opts.command === 'measure' && !opts.live && opts.task) throw new UsageError('--task needs --live, because it makes real requests with your Claude account.');
  if (opts.command === 'add' || opts.command === 'measure') {
    // Same shorthand as `npx skills add owner/repo@skill-name`.
    const at = opts.positionals[0]?.match(/^([\w.-]+\/[\w.-]+)@([\w.-]+)$/);
    if (at && !fs.existsSync(at[0])) {
      opts.positionals[0] = at[1];
      opts.selectedSkills.push(at[2]);
    }
    // `--skill '*'` means every skill, which is also what an empty selection scans and installs.
    if (opts.selectedSkills.includes('*')) opts.selectedSkills = [];
  }
  return opts;
}

class UsageError extends Error {}

const KNOWN_OPTIONS = [
  '--help', '--version', '--local-only', '--dedup-by-name', '--offline', '--exact', '--json', '--sarif',
  '--badge', '--strict', '--global', '--dry-run', '--yes', '--force', '--fleet', '--scope', '--skill', '--agent', '--copy',
  '--live', '--task', '--runs', '--model', '--out', '--ai-review', '--ai-max'
];

function editDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

function suggestOption(flag) {
  const normalized = flag.startsWith('--') ? flag : `-${flag}`;
  let best = null;
  let bestDist = Infinity;
  for (const opt of KNOWN_OPTIONS) {
    const d = editDistance(normalized, opt);
    if (d < bestDist) { best = opt; bestDist = d; }
  }
  return bestDist <= 3 ? best : null;
}

const QUICK_START = `skill-gate v${VERSION}: scan Agent Skills (SKILL.md) for security risks, token cost and trigger collisions.

Not sure where to start? Try:
  npx @eliot5566/skill-gate demo                 See it catch a malicious skill (offline, 10 seconds)
  npx @eliot5566/skill-gate anthropics/skills    Scan a GitHub skill repo
  npx @eliot5566/skill-gate ./my-skills          Scan a local folder
  npx @eliot5566/skill-gate --local-only         Audit the skills already installed here
  npx @eliot5566/skill-gate --help               All commands and options`;

const EXIT_ERROR = 3;

function fail(message) {
  // Thrown (not process.exit) so the `finally` block still removes a temporary clone.
  throw new Error(message);
}

/**
 * Parse a remote GitHub target: `owner/repo`, `owner/repo/sub/path`, or a github.com URL
 * (`https://github.com/owner/repo[.git][/tree/<ref>/<sub/path>]`). Returns null for local paths.
 */
function parseRemoteTarget(target) {
  if (!target || fs.existsSync(target)) return null;
  const url = target.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+)(?:\/(.+?))?)?\/?$/);
  if (url) return { slug: `${url[1]}/${url[2]}`, ref: url[3] || null, subPath: url[4] || null };
  if (/^[a-z]+:\/\//i.test(target)) return { unsupported: true };
  const slug = target.match(/^([A-Za-z0-9_-][A-Za-z0-9_.-]*)\/([A-Za-z0-9_-][A-Za-z0-9_.-]*?)(?:\.git)?(?:\/(.+))?$/);
  if (slug && !target.startsWith('.') && !/^[A-Za-z]:/.test(target)) {
    return { slug: `${slug[1]}/${slug[2]}`, ref: null, subPath: slug[3] || null };
  }
  return null;
}

function cloneShallow({ slug, ref }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-'));
  const url = `https://github.com/${slug}.git`;
  const args = ['clone', '--depth', '1', '--quiet'];
  if (ref) args.push('--branch', ref);
  args.push(url, tmpDir);
  try {
    // Never wait on a username/password prompt: a typo in owner/repo should fail fast, not hang.
    execFileSync('git', args, {
      stdio: 'pipe',
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' }
    });
  } catch (err) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw new Error(explainCloneError(err, { slug, ref, url }));
  }
  return tmpDir;
}

function explainCloneError(err, { slug, ref, url }) {
  if (err.code === 'ENOENT') {
    return `git is not installed (or not on PATH), so ${slug} cannot be downloaded. ` +
      'Install git from https://git-scm.com, or download the repo yourself and pass the local folder.';
  }
  const stderr = (err.stderr ? err.stderr.toString() : err.message).trim();
  if (/could not read Username|Repository not found|terminal prompts disabled|Authentication failed/i.test(stderr)) {
    return `GitHub repo "${slug}" was not found (check the spelling, or it may be private). ` +
      'For a private repo, clone it yourself and pass the local folder.';
  }
  if (ref && /Remote branch .* not found|couldn't find remote ref/i.test(stderr)) {
    return `branch or tag "${ref}" was not found in ${slug}.`;
  }
  if (/Could not resolve host|unable to access|timed out|Connection refused/i.test(stderr)) {
    return `could not reach github.com to download ${slug} (offline or behind a proxy?). ` +
      'Clone it yourself and pass the local folder.';
  }
  return `could not clone ${url}${ref ? ` (ref ${ref})` : ''}: ${stderr.split('\n').pop()}`;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    process.stderr.write(`skill-gate: ${err.message}\n`);
    process.exitCode = EXIT_ERROR;
    return;
  }
  if (opts.version) return writeAndExit(VERSION, 0);
  if (opts.help) return printHelp();

  // Subcommand: demo (bundled samples, offline, always exits 0 when the scanner works)
  if (opts.command === 'demo') {
    const results = await runDemo({ exact: opts.exact });
    if (opts.json) {
      return writeAndExit(JSON.stringify(results.map(r => ({ sample: r.sample.folder, report: r.report })), null, 2), 0);
    }
    return writeAndExit(formatDemo(results, { formatTerminalReport }), 0, { starHint: true });
  }

  // Subcommand: diff <before> <after>
  if (opts.command === 'diff') {
    if (opts.positionals.length < 2) {
      process.stderr.write('Usage: skill-gate diff <before-path> <after-path> [options]\n');
      process.exit(EXIT_ERROR);
    }
    const [beforePath, afterPath] = opts.positionals;
    for (const p of [beforePath, afterPath]) {
      if (!fs.existsSync(p)) fail(`path not found: ${p} (diff compares two local folders)`);
    }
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
    // No target: show a short getting-started screen. Exit 3 keeps `skill-gate $EMPTY_VAR` from passing in CI.
    process.stdout.write(`${QUICK_START}\n`, () => process.exit(EXIT_ERROR));
    return;
  }

  let scanTarget = target;
  let cleanupDir = null;

  try {
    if (!opts.localOnly && scanTarget) {
      const remote = parseRemoteTarget(scanTarget);
      if (remote?.unsupported) {
        fail(`unsupported URL "${scanTarget}". Use owner/repo, a github.com URL, or a local path.`);
      } else if (remote) {
        if (opts.offline) {
          fail(`"${scanTarget}" does not exist locally and --offline is set.`);
        }
        cleanupDir = cloneShallow(remote);
        scanTarget = remote.subPath ? path.join(cleanupDir, remote.subPath) : cleanupDir;
        if (!fs.existsSync(scanTarget)) fail(`path "${remote.subPath}" not found in ${remote.slug}.`);
      } else if (!fs.existsSync(scanTarget)) {
        fail(`path not found: ${scanTarget}`);
      }
    }

    const report = await scanSkills({
      targetPath: scanTarget,
      localOnly: opts.localOnly,
      scope: opts.scope,
      customFleetDir: opts.fleet,
      strict: opts.strict,
      exact: opts.exact,
      dedupByName: opts.dedupByName,
      // `skill-gate-ignore` comments are for authors checking their own folder. They come with the skill, so they
      // count for nothing when deciding whether to install it or when scanning someone else's repo.
      honorIgnores: opts.command === 'scan' && !cleanupDir,
      selectedSkills: opts.command !== 'scan' ? opts.selectedSkills.filter(Boolean) : []
    });

    if (!opts.localOnly && report.target.skillsCount === 0) {
      fail(`no SKILL.md found under ${target}. Nothing was scanned, so no verdict was given.`);
    }

    if (cleanupDir && target) {
      report.target.source = target;
      report.target.cloned = true;
      try {
        report.coverage.commit = execFileSync('git', ['-C', cleanupDir, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      } catch { /* the content hash still identifies what was scanned */ }
    }

    if (opts.aiReview && report.verdict === 'BLOCK') {
      process.stderr.write('AI review skipped: the scan already says BLOCK.\n');
    } else if (opts.aiReview) {
      const wanted = new Set(opts.selectedSkills);
      const skills = discoverSkills(scanTarget, { deduplicateMirrors: true }).filter(s => !wanted.size || wanted.has(s.name) || wanted.has(s.folderName));
      if (skills.length > opts.aiMax) {
        fail(`--ai-review would make ${skills.length} requests to Claude, one per skill. Pick skills with --skill <name>, or allow it with --ai-max ${skills.length}.`);
      }
      process.stderr.write(`Sending the text of ${skills.length} skill(s) to Claude with your Claude Code sign-in.\n`);
      applyAiReview(report, await reviewSkills(skills, { model: opts.model, log: m => process.stderr.write(`${m}\n`) }), { strict: opts.strict });
    }

    // Subcommand: measure <source> (same prompt with and without the skill)
    if (opts.command === 'measure') {
      if (report.verdict === 'BLOCK') {
        process.stderr.write(`skill-gate: not measured. The scan says BLOCK (${report.summary.counts.CRITICAL} critical finding(s)), and measuring would load this skill into Claude Code.\n`);
        process.exitCode = 2;
        return;
      }
      if (opts.live && report.summary.counts.HIGH > 0 && !opts.yes) {
        process.stderr.write(`skill-gate: not measured. The scan has ${report.summary.counts.HIGH} HIGH finding(s). Read them first (run a normal scan), then add --yes.\n`);
        process.exitCode = 1;
        return;
      }
      const wanted = new Set(opts.selectedSkills);
      const skills = discoverSkills(scanTarget, { deduplicateMirrors: true, dedupByName: true })
        .filter(s => !wanted.size || wanted.has(s.name) || wanted.has(s.folderName));
      if (!skills.length) fail(`no SKILL.md found in ${target}`);
      const result = await measureSkills({
        skills, live: opts.live, task: opts.task, runs: opts.runs, model: opts.model, log: m => process.stderr.write(`${m}\n`)
      });
      result.source = target;
      result.scan = { verdict: report.verdict, counts: report.summary.counts, skillGate: VERSION };
      if (opts.out) fs.writeFileSync(opts.out, `${JSON.stringify(result, null, 2)}\n`);
      return writeAndExit(opts.json ? JSON.stringify(result, null, 2) : formatMeasure(result), 0);
    }

    // Subcommand: add <source> (daily-driver gatekeeper wrapper)
    if (opts.command === 'add') {
      const gate = evaluateAddGate(report, { force: opts.force, yes: opts.yes });
      const npxArgs = buildSkillsAddArgs({
        source: target,
        selectedSkills: opts.selectedSkills,
        agents: opts.agents,
        global: opts.global,
        copy: opts.copy,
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
          return writeAndExit(text, 0, { starHint: true });
        }
        process.stdout.write(text + `Executing → ${cmdPreview}\n\n`, () => {
          const code = executeSkillsAdd(npxArgs);
          // Only after a successful install: a failed npx skills add should end on its own error.
          if (code === 0) printStarHint(() => process.exit(code));
          else process.exit(code);
        });
        return;
      }
      return writeAndExit(text, gate.exitCode, { starHint: true });
    }

    if (opts.localOnly && report.target.skillsCount === 0 && !opts.json && !opts.sarif && !opts.badge) {
      return writeAndExit([
        `skill-gate v${VERSION}: no installed skills found, so there is nothing to audit yet.`,
        '',
        'Looked in: the skills folders of .claude, .agents, .codex, .cursor and .gemini, in your home folder and',
        'from this folder up to the repo root' + (opts.scope !== 'all' ? ` (scope: ${opts.scope}).` : '.'),
        '',
        'Try instead:',
        '  npx @eliot5566/skill-gate demo                 See what a scan looks like',
        '  npx @eliot5566/skill-gate anthropics/skills    Scan a GitHub skill repo before installing it'
      ].join('\n'), 0);
    }

    // Default command: scan
    let output;
    if (opts.json) output = JSON.stringify(report, null, 2);
    else if (opts.sarif) output = formatSarif(report);
    else if (opts.badge) output = formatBadge(report);
    else output = formatTerminalReport(report);

    writeAndExit(output, report.exitCode, { starHint: !opts.json && !opts.sarif && !opts.badge });
  } catch (err) {
    process.stderr.write(`skill-gate error: ${err.message}\n`);
    process.exitCode = EXIT_ERROR;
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

main().catch(err => {
  process.stderr.write(`skill-gate error: ${err.message}\n`);
  process.exitCode = EXIT_ERROR;
});
