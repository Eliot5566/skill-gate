// Reads the command line. Every option is one row in OPTIONS, which also feeds the "did you mean" hint.
import { splitShorthand } from '../source.mjs';

export class UsageError extends Error {}

export const COMMANDS = ['add', 'diff', 'demo', 'measure'];

/** Reads a whole number in [min, max] or explains what was expected. */
const number = (flag, min, max) => value => {
  if (!/^\d{1,6}$/.test(value) || Number(value) < min || Number(value) > max) throw new UsageError(`${flag} must be a number from ${min} to ${max}.`);
  return Number(value);
};
const oneOf = (flag, ...allowed) => value => {
  if (!allowed.includes(value)) throw new UsageError(`${flag} must be ${allowed.slice(0, -1).join(', ')} or ${allowed.at(-1)} (got "${value}")`);
  return value;
};
const modelName = value => {
  if (!/^[\w.:[\]-]+$/.test(value)) throw new UsageError(`--model has characters that are not allowed: "${value}"`);
  return value;
};

// key: name in the result. A row without `value` is a switch. `example` marks a value that cannot start with a dash.
const OPTIONS = {
  '--help': { key: 'help', short: '-h' },
  '--version': { key: 'version', short: '-v' },
  '--local-only': { key: 'localOnly' },
  '--dedup-by-name': { key: 'dedupByName' },
  '--offline': { key: 'offline' },
  '--exact': { key: 'exact' },
  '--json': { key: 'json' },
  '--sarif': { key: 'sarif' },
  '--badge': { key: 'badge' },
  '--strict': { key: 'strict' },
  '--global': { key: 'global', short: '-g' },
  '--copy': { key: 'copy' },
  '--no-pin': { key: 'noPin' },
  '--live': { key: 'live' },
  '--ai-review': { key: 'aiReview' },
  '--dry-run': { key: 'dryRun' },
  '--yes': { key: 'yes', short: '-y' },
  '--force': { key: 'force' },
  '--ai-max': { key: 'aiMax', value: number('--ai-max', 1, 9999), default: 10 },
  '--task': { key: 'task', value: v => v },
  '--runs': { key: 'runs', value: number('--runs', 1, 20), default: 3 },
  '--model': { key: 'model', value: modelName },
  '--out': { key: 'out', value: v => v },
  '--fleet': { key: 'fleet', value: v => v, example: './skills' },
  '--scope': { key: 'scope', value: oneOf('--scope', 'all', 'global', 'project'), example: 'global', default: 'all' },
  '--skill': { key: 'selectedSkills', short: '-s', value: v => v, example: 'my-skill', many: true },
  '--agent': { key: 'agents', short: '-a', value: v => v, example: 'claude-code', many: true }
};
const BY_FLAG = new Map(Object.entries(OPTIONS).flatMap(([flag, o]) => [[flag, o], ...(o.short ? [[o.short, o]] : [])]));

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
  const ranked = Object.keys(OPTIONS).map(o => [editDistance(normalized, o), o]).sort((a, b) => a[0] - b[0]);
  return ranked[0][0] <= 3 ? ranked[0][1] : null;
}

export function parseArgs(argv) {
  const opts = { command: COMMANDS.includes(argv[0]) ? argv[0] : 'scan', positionals: [] };
  for (const o of Object.values(OPTIONS)) opts[o.key] = o.many ? [] : o.value ? o.default ?? null : false;

  for (let i = opts.command === 'scan' ? 0 : 1; i < argv.length; i++) {
    const arg = argv[i];
    const option = BY_FLAG.get(arg);
    if (option?.value) {
      const value = argv[++i];
      if (value === undefined || (option.example && value.startsWith('-'))) {
        throw new UsageError(`${arg} needs a value${option.example ? `, e.g. ${arg} ${option.example}` : ''}.`);
      }
      const parsed = option.value(value);
      if (option.many) opts[option.key].push(parsed);
      else opts[option.key] = parsed;
    } else if (option) {
      opts[option.key] = true;
    } else if (arg.startsWith('-') && arg !== '-') {
      const guess = suggestOption(arg);
      throw new UsageError(`unknown option ${arg}${guess ? ` (did you mean ${guess}?)` : ''}. Run with --help to see all options.`);
    } else {
      opts.positionals.push(arg);
    }
  }

  if (opts.command !== 'diff' && opts.positionals.length) {
    const { target, skill } = splitShorthand(opts.positionals[0]);
    opts.positionals[0] = target;
    if (skill) opts.selectedSkills.push(skill);
  }
  // `--skill '*'` means every skill, which is also what an empty selection scans and installs.
  if (opts.selectedSkills.includes('*')) opts.selectedSkills = [];
  checkCombinations(opts);
  return opts;
}

function checkCombinations(opts) {
  if (opts.aiReview && (opts.localOnly || !['scan', 'add'].includes(opts.command))) {
    throw new UsageError('--ai-review works when you scan or add a repo or folder. To review an installed skill, pass its folder.');
  }
  if (opts.aiReview && opts.offline) throw new UsageError('--ai-review sends the skill text to Claude, so it cannot run with --offline.');
  if (opts.command === 'measure' && !opts.live && opts.task) throw new UsageError('--task needs --live, because it makes real requests with your Claude account.');
}
