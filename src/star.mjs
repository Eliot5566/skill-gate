/**
 * One friendly line at the end of a human-facing run that points to the GitHub repo.
 * People who run skill-gate through npx never see the repo page, so this is the only place they learn where it lives.
 *
 * It is written to stderr, so piped or redirected stdout never contains it, and it is skipped when:
 *   - the run produced machine-readable output (--json, --sarif, --badge),
 *   - stderr is not a terminal (scripts, pipes, most CI logs),
 *   - CI is set, or SKILL_GATE_NO_STAR is set (any value except "", "0" or "false").
 */
export const REPO_URL = 'https://github.com/Eliot5566/skill-gate';

function isOn(value) {
  if (value === undefined || value === null) return false;
  const v = String(value).trim().toLowerCase();
  return v !== '' && v !== '0' && v !== 'false';
}

export function shouldShowStarHint({ env = process.env, stream = process.stderr, machineOutput = false } = {}) {
  if (machineOutput) return false;
  if (!stream || !stream.isTTY) return false;
  if (isOn(env.SKILL_GATE_NO_STAR) || isOn(env.CI)) return false;
  return true;
}

export function formatStarHint({ useColor = false } = {}) {
  const text = `★ If skill-gate helped, a GitHub star helps others find it: ${REPO_URL}`;
  const hide = '  (hide this line: SKILL_GATE_NO_STAR=1)';
  return useColor ? `\x1b[2m${text}${hide}\x1b[0m` : `${text}${hide}`;
}
