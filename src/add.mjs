import { spawnSync } from 'node:child_process';

/**
 * Safe install gatekeeper wrapper for `npx skills add <source>`.
 * Evaluates scan report policy and blocks CRITICAL installs unless --force is given.
 */
export function buildSkillsAddArgs({ source, selectedSkills = [], agents = [], global = false, copy = false, yes = false }) {
  const args = ['skills', 'add', source];
  for (const name of selectedSkills) {
    args.push('--skill', name);
  }
  for (const agent of agents) {
    args.push('--agent', agent);
  }
  if (global) args.push('-g');
  if (copy) args.push('--copy');
  if (yes) args.push('-y');
  return args;
}

export function evaluateAddGate(report, { force = false, yes = false } = {}) {
  if (report.verdict === 'BLOCK' && !force) {
    return {
      allowed: false,
      exitCode: 2,
      reason: `Blocked by skill-gate (score ${report.score}/100, ${report.summary.counts.CRITICAL} critical finding(s)). Re-run with --force only after manual code review.`
    };
  }
  if (report.verdict === 'WARN' && !yes && !force) {
    return {
      allowed: false,
      exitCode: 1,
      reason: `Paused on WARN (score ${report.score}/100). Re-run with --yes to proceed after reviewing warnings, or pass --skill <name> to install selectively.`
    };
  }
  return {
    allowed: true,
    exitCode: 0,
    reason: report.verdict === 'PASS' ? 'Security & token gate passed.' : 'Override accepted (--yes / --force).'
  };
}

export function executeSkillsAdd(npxArgs, { platform = process.platform, spawn = spawnSync } = {}) {
  if (platform === 'win32') {
    // npx is npx.cmd on Windows: it cannot be spawned without a shell (ENOENT / EINVAL since Node 18.20.2).
    // Arguments come from the user's own command line; refuse cmd.exe metacharacters rather than quote them.
    const bad = npxArgs.find(a => /[&|<>^%!"`\r\n]/.test(a));
    if (bad) {
      process.stderr.write(`skill-gate error: refusing to pass "${bad}" through cmd.exe; run npx skills add manually.\n`);
      return 3;
    }
    const res = spawn('npx.cmd', npxArgs.map(a => (/\s/.test(a) ? `"${a}"` : a)), { stdio: 'inherit', shell: true });
    if (res.error) process.stderr.write(`skill-gate error: could not run npx: ${res.error.message}\n`);
    return res.status ?? 1;
  }
  const res = spawn('npx', npxArgs, { stdio: 'inherit' });
  if (res.error) process.stderr.write(`skill-gate error: could not run npx: ${res.error.message}\n`);
  return res.status ?? 1;
}
