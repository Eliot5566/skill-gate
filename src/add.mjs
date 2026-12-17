import { spawnSync } from 'node:child_process';

/**
 * Safe install gatekeeper wrapper for `npx skills add <source>`.
 * Evaluates scan report policy and blocks CRITICAL installs unless --force is given.
 */
export function buildSkillsAddArgs({ source, selectedSkills = [], global = false, yes = false }) {
  const args = ['skills', 'add', source];
  for (const name of selectedSkills) {
    args.push('--skill', name);
  }
  if (global) args.push('-g');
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

export function executeSkillsAdd(npxArgs) {
  const res = spawnSync('npx', npxArgs, { stdio: 'inherit' });
  return res.status ?? 1;
}
