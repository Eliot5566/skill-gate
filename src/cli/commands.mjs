// One function per command. Each prints its result and sets the exit code; errors are thrown and reported by main().
import fs from 'node:fs';
import { buildSkillsAddArgs, evaluateAddGate, executeSkillsAdd } from '../add.mjs';
import { applyAiReview, reviewSkills } from '../ai-review.mjs';
import { formatDemo, runDemo } from '../demo.mjs';
import { diffSkillTargets, formatDiffReport } from '../diff.mjs';
import { VERSION, runScan, scanSkills } from '../index.mjs';
import { formatMeasure, measureSkills } from '../measure.mjs';
import { formatBadge, formatSarif, formatTerminalReport } from '../reporter.mjs';
import { resolveSource } from '../source.mjs';
import { note, printStarHint, toJson, writeAndExit } from './output.mjs';

export const EXIT_ERROR = 3;

const scanOptions = opts => ({
  scope: opts.scope, customFleetDir: opts.fleet, strict: opts.strict, exact: opts.exact, dedupByName: opts.dedupByName
});

/** Fetch (when remote) and scan the target. Returns { report, skills, source }. */
async function scanTarget(opts, target) {
  const source = await resolveSource(target, { offline: opts.offline });
  const { report, skills } = await runScan({
    ...scanOptions(opts),
    targetPath: source.path,
    linkRoot: source.linkRoot,
    // `skill-gate-ignore` comments are for authors checking their own folder. They come with the skill, so they
    // count for nothing when deciding whether to install it or when scanning someone else's repo.
    honorIgnores: opts.command === 'scan' && !source.commit,
    selectedSkills: opts.selectedSkills
  });
  if (report.target.skillsCount === 0) {
    throw new Error(`no SKILL.md found under ${target}. Nothing was scanned, so no verdict was given.`);
  }
  if (source.commit) {
    report.target.source = target;
    report.target.cloned = true;
    report.coverage.commit = source.commit;
  }
  if (opts.aiReview) await addAiReview(report, skills, opts);
  return { report, skills, source };
}

async function addAiReview(report, skills, opts) {
  if (report.verdict === 'BLOCK') return note('AI review skipped: the scan already says BLOCK.');
  if (skills.length > opts.aiMax) {
    throw new Error(`--ai-review would make ${skills.length} requests to Claude, one per skill. Pick skills with --skill <name>, or allow it with --ai-max ${skills.length}.`);
  }
  note(`Sending the text of ${skills.length} skill(s) to Claude with your Claude Code sign-in.`);
  applyAiReview(report, await reviewSkills(skills, { model: opts.model, log: note }), { strict: opts.strict });
}

function printReport(report, opts) {
  const format = opts.json ? toJson : opts.sarif ? formatSarif : opts.badge ? formatBadge : formatTerminalReport;
  writeAndExit(format(report), report.exitCode, { starHint: format === formatTerminalReport });
}

export async function scan(opts, [target]) {
  printReport((await scanTarget(opts, target)).report, opts);
}

/** `--local-only`: audit the installed skills. */
export async function audit(opts) {
  const report = await scanSkills({ ...scanOptions(opts), localOnly: true });
  if (report.target.skillsCount > 0 || opts.json || opts.sarif || opts.badge) return printReport(report, opts);
  writeAndExit([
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

/** `demo`: bundled samples, offline, always exits 0 when the scanner works. */
export async function demo(opts) {
  const results = await runDemo({ exact: opts.exact });
  if (opts.json) return writeAndExit(toJson(results.map(r => ({ sample: r.sample.folder, report: r.report }))), 0);
  writeAndExit(formatDemo(results, { formatTerminalReport }), 0, { starHint: true });
}

export async function diff(opts, [beforePath, afterPath]) {
  if (!afterPath) throw new Error('diff needs two folders: skill-gate diff <before-path> <after-path>');
  for (const p of [beforePath, afterPath]) {
    if (!fs.existsSync(p)) throw new Error(`path not found: ${p} (diff compares two local folders)`);
  }
  const result = await diffSkillTargets({ beforePath, afterPath, ...scanOptions(opts) });
  writeAndExit(opts.json ? toJson(result) : formatDiffReport(result), result.exitCode);
}

/** `measure`: the same prompt with and without the skill. */
export async function measure(opts, [target]) {
  const { report, skills } = await scanTarget({ ...opts, dedupByName: true }, target);
  const { counts } = report.summary;
  if (report.verdict === 'BLOCK') {
    note(`skill-gate: not measured. The scan says BLOCK (${counts.CRITICAL} critical finding(s)), and measuring would load this skill into Claude Code.`);
    process.exitCode = 2;
    return;
  }
  if (opts.live && counts.HIGH > 0 && !opts.yes) {
    note(`skill-gate: not measured. The scan has ${counts.HIGH} HIGH finding(s). Read them first (run a normal scan), then add --yes.`);
    process.exitCode = 1;
    return;
  }
  const result = await measureSkills({ skills, live: opts.live, task: opts.task, runs: opts.runs, model: opts.model, log: note });
  result.source = target;
  result.scan = { verdict: report.verdict, counts, skillGate: VERSION };
  if (opts.out) fs.writeFileSync(opts.out, `${toJson(result)}\n`);
  writeAndExit(opts.json ? toJson(result) : formatMeasure(result), 0);
}

/** `add`: scan, then hand the scanned commit to `npx skills add` when the gate allows it. */
export async function add(opts, [target]) {
  const { report, source } = await scanTarget(opts, target);
  const gate = evaluateAddGate(report, { force: opts.force, yes: opts.yes });
  const npxArgs = buildSkillsAddArgs({
    ...opts, source: opts.noPin ? target : source.installSource
  });
  const command = `npx ${npxArgs.join(' ')}`;
  if (opts.json) return writeAndExit(toJson({ gate, command, report }), gate.allowed ? 0 : gate.exitCode);

  let text = `${formatTerminalReport(report)}\n\nGATE: ${gate.allowed ? 'ALLOWED' : 'DENIED'} — ${gate.reason}\n`;
  if (!gate.allowed) return writeAndExit(text, gate.exitCode, { starHint: true });
  if (source.commit) {
    text += opts.noPin
      ? 'Not pinned (--no-pin): a commit pushed after this scan would be installed without being scanned.\n'
      : `Installs commit ${source.commit.slice(0, 12)}, the one that was scanned. To update later, run skill-gate add again.\n`;
  }
  if (opts.dryRun) return writeAndExit(`${text}DRY-RUN: would execute → ${command}`, 0, { starHint: true });
  process.stdout.write(`${text}Executing → ${command}\n\n`, () => {
    const code = executeSkillsAdd(npxArgs);
    // Only after a successful install: a failed npx skills add should end on its own error.
    if (code === 0) printStarHint(() => process.exit(code));
    else process.exit(code);
  });
}
