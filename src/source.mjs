// Turns what a person typed (a folder, owner/repo, a github.com URL) into a local folder to scan, and remembers the
// exact commit, so that `add` installs the files that were scanned and not whatever the branch holds a moment later.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { mayHoldSkills } from './discovery.mjs';

const GIT_TIMEOUT_MS = 10 * 60_000;
const temporary = new Set();
let cleanupInstalled = false;

/** A temporary folder that is removed when the process ends, also after Ctrl+C. */
function makeTempDir() {
  if (!cleanupInstalled) {
    cleanupInstalled = true;
    process.on('exit', () => {
      for (const dir of temporary) {
        try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 }); } catch { /* the system clears its temp folder */ }
      }
    });
    for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) process.on(signal, () => process.exit(code));
  }
  // The real path: links in the clone are compared with it, and /tmp is itself a link on macOS.
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-')));
  temporary.add(dir);
  return dir;
}

const VERSION_PIN_RE = /^(v?\d+(\.\d+)+(-[\w.-]+)?|[0-9a-f]{40})$/i;

/**
 * Split the `owner/repo@name` shorthand of `npx skills add`. A version or commit after the @ is a ref, else a skill.
 */
export function splitShorthand(target) {
  const at = target?.match(/^([\w.-]+\/[\w.-]+)@([\w.-]+)$/);
  if (!at || fs.existsSync(target)) return { target };
  return VERSION_PIN_RE.test(at[2]) ? { target: `${at[1]}#${at[2]}` } : { target: at[1], skill: at[2] };
}

/**
 * Parse a GitHub target: `owner/repo`, `owner/repo#ref`, `owner/repo/sub/path`, or a github.com URL
 * (`https://github.com/owner/repo[.git][/tree/<ref>/<sub/path>]`). Returns null for local paths.
 */
export function parseRemoteTarget(target) {
  if (!target || fs.existsSync(target)) return null;
  const [base, fragment = null] = target.split(/#(.*)/s);
  const url = base.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+)(?:\/(.+?))?)?\/?$/);
  if (url) return { slug: `${url[1]}/${url[2]}`, ref: checkRef(fragment || url[3]), subPath: url[4] || null };
  if (/^[a-z]+:\/\//i.test(target)) return { unsupported: true };
  const slug = base.match(/^([A-Za-z0-9_-][A-Za-z0-9_.-]*)\/([A-Za-z0-9_-][A-Za-z0-9_.-]*?)(?:\.git)?(?:\/(.+))?$/);
  if (slug && !target.startsWith('.') && !/^[A-Za-z]:/.test(target)) {
    return { slug: `${slug[1]}/${slug[2]}`, ref: checkRef(fragment), subPath: slug[3] || null };
  }
  return null;
}

/** A ref goes to git as an argument: it must not be an option or a refspec. */
function checkRef(ref) {
  if (!ref) return null;
  if (/^[-+]|[\s:^~?*[\\]|\.\./.test(ref)) throw new Error(`"${ref}" is not a valid branch, tag or commit.`);
  return ref;
}

// Inside a git hook these point at the user's own repository, and would send our init and checkout there.
const REPO_ENV = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE', 'GIT_PREFIX'];
const cleanEnv = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !REPO_ENV.includes(k.toUpperCase())));

const run = promisify(execFile);
const git = async (cwd, args, env = {}) => (await run('git', args, {
  cwd, encoding: 'utf8', timeout: GIT_TIMEOUT_MS, maxBuffer: 256 * 1024 * 1024,
  // Never wait on a username/password prompt: a typo in owner/repo should fail fast, not hang.
  env: { ...cleanEnv(), GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never', ...env }
})).stdout;

/** Fetch the submodules an installer would look into. One that fails stays empty and is reported by the scan. */
async function fetchSkillSubmodules(dir) {
  if (!fs.existsSync(path.join(dir, '.gitmodules'))) return;
  const links = (await git(dir, ['ls-files', '-s', '-z'])).split('\0').filter(l => l.startsWith('160000 ')).map(l => l.slice(l.indexOf('\t') + 1));
  for (const link of links.filter(l => mayHoldSkills(l, dir)).slice(0, 50)) {
    try {
      await git(dir, ['submodule', 'update', '--init', '--recursive', '--depth', '1', '--', link], { GIT_ALLOW_PROTOCOL: 'https', GIT_LITERAL_PATHSPECS: '1' });
    } catch { /* SG-SCOPE-01 */ }
  }
}

/** Shallow-fetch one commit of a GitHub repo, into a temporary folder unless `dir` is given. Returns { dir, commit }. */
export async function fetchRepo({ slug, ref = null }, dir = makeTempDir()) {
  const url = `https://github.com/${slug}.git`;
  try {
    await git(dir, ['init', '--quiet']);
    await git(dir, ['remote', 'add', 'origin', url]);
    // Unlike `clone --branch`, a fetch also takes a commit id.
    await git(dir, ['fetch', '--quiet', '--depth', '1', 'origin', ref || 'HEAD']);
    await git(dir, ['checkout', '--quiet', '--detach', 'FETCH_HEAD']);
    await fetchSkillSubmodules(dir);
    return { dir, commit: (await git(dir, ['rev-parse', 'HEAD'])).trim() };
  } catch (err) {
    throw new Error(explainGitError(err, { slug, ref, url }));
  }
}

function explainGitError(err, { slug, ref, url }) {
  if (err.code === 'ENOENT') {
    return `git is not installed (or not on PATH), so ${slug} cannot be downloaded. ` +
      'Install git from https://git-scm.com, or download the repo yourself and pass the local folder.';
  }
  const stderr = String(err.stderr || err.message).trim();
  if (/could not read Username|Repository not found|terminal prompts disabled|Authentication failed/i.test(stderr)) {
    return `GitHub repo "${slug}" was not found (check the spelling, or it may be private). ` +
      'For a private repo, clone it yourself and pass the local folder.';
  }
  if (ref && /Remote branch .* not found|couldn't find remote ref|not our ref/i.test(stderr)) {
    return `branch, tag or commit "${ref}" was not found in ${slug}. A commit needs its full 40-character id.`;
  }
  if (err.killed || /Could not resolve host|unable to access|timed out|Connection refused/i.test(stderr)) {
    return `could not reach github.com to download ${slug} (offline or behind a proxy?). ` +
      'Clone it yourself and pass the local folder.';
  }
  return `could not download ${url}${ref ? ` (ref ${ref})` : ''}: ${stderr.split('\n').pop()}`;
}

/**
 * Resolve a target to a folder on disk.
 * Returns { path, linkRoot, commit, installSource }: linkRoot and commit are null for a local folder, and installSource
 * is what to hand to `npx skills add` to get exactly the scanned commit.
 */
export async function resolveSource(target, { offline = false } = {}) {
  const remote = parseRemoteTarget(target);
  if (remote?.unsupported) throw new Error(`unsupported URL "${target}". Use owner/repo, a github.com URL, or a local path.`);
  if (!remote) {
    if (!fs.existsSync(target)) throw new Error(`path not found: ${target}`);
    return { path: target, linkRoot: null, commit: null, installSource: target };
  }
  if (offline) throw new Error(`"${target}" does not exist locally and --offline is set.`);
  const { dir, commit } = await fetchRepo(remote);
  const full = remote.subPath ? path.join(dir, remote.subPath) : dir;
  let real = null;
  try { real = fs.realpathSync(full); } catch { /* not there */ }
  if (!real) throw new Error(`path "${remote.subPath}" not found in ${remote.slug}.`);
  if (real !== dir && !real.startsWith(dir + path.sep)) throw new Error(`path "${remote.subPath}" leads outside ${remote.slug}.`);
  return { path: full, linkRoot: dir, commit, installSource: pinnedSource(remote, commit) };
}

/** `npx skills add` accepts a commit id after `#`, or in a /tree/ URL when only a folder of the repo is wanted. */
export function pinnedSource({ slug, subPath }, commit) {
  const folder = subPath?.replace(/(^|\/)skill\.md$/i, '').replace(/^\/+|\/+$/g, '');
  return folder ? `https://github.com/${slug}/tree/${commit}/${encodeURI(folder)}` : `${slug}#${commit}`;
}
