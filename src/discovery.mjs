// Finds every skill in a folder. The rule for each choice here: a skill that `npx skills add` could install must be
// found and scanned, and a part that cannot be read is reported as a gap, never skipped in silence.
import fs from 'node:fs';
import path from 'node:path';
import { parseFrontmatter } from './frontmatter.mjs';
import { readSkillFiles, resolveLink } from './files.mjs';

// Never descended into. A SKILL.md directly inside one of them still counts, as it does for the installer.
const IGNORED_DIRS = new Set(['.git', 'node_modules', '__pycache__']);
const MAX_FOLDERS = 300_000;

const slashes = p => p.replace(/\\/g, '/');
const realOr = p => {
  try { return fs.realpathSync(p); } catch { return p; }
};

/**
 * The folder that links may point into: the clone or repository that holds the target, else the target itself.
 * A repository in the home folder (dotfiles) does not count, or a link could reach ~/.ssh.
 */
function findLinkRoot(dir, home = process.env.HOME || process.env.USERPROFILE || '') {
  const homeReal = home && realOr(home);
  for (let d = dir; d !== homeReal; d = path.dirname(d)) {
    if (fs.existsSync(path.join(d, '.git'))) return d;
    if (path.dirname(d) === d) break;
  }
  return dir;
}

/** `SKILL.md`, or another spelling of it: installers and case-insensitive file systems accept `skill.md` too. */
function findSkillMd(dir, entries, roots) {
  const isFile = e => e.isFile() || (e.isSymbolicLink() && resolveLink(path.join(dir, e.name), roots).isDirectory === false);
  const names = entries.filter(e => e.name.toLowerCase() === 'skill.md' && isFile(e)).map(e => e.name).sort();
  return names.includes('SKILL.md') ? 'SKILL.md' : names[0] || null;
}

/** Submodule folders named in .gitmodules that are empty here, because the checkout did not fetch them. */
function missingSubmodules(dir) {
  let text;
  try { text = fs.readFileSync(path.join(dir, '.gitmodules'), 'utf8'); } catch { return []; }
  const missing = [];
  for (const m of text.matchAll(/^\s*path\s*=\s*(.+?)\s*$/gm)) {
    const full = path.resolve(dir, m[1].replace(/^"(.*)"$/, '$1'));
    let empty = true;
    try { empty = fs.readdirSync(full).length === 0; } catch { /* not there */ }
    if (empty) missing.push(full);
  }
  return missing;
}

/** True when an installer would look for skills at this path, so a missing submodule there matters. */
export function mayHoldSkills(relPath, root) {
  if (/(^|\/)[^/]*skills?[^/]*(\/|$)/i.test(relPath)) return true;
  const parts = relPath.split('/');
  for (let i = 0; i < parts.length; i++) {
    const dir = path.join(root, ...parts.slice(0, i));
    try { if (fs.readdirSync(dir).some(n => n.toLowerCase() === 'skill.md')) return true; } catch { /* not there */ }
  }
  return ['plugin.json', 'marketplace.json'].some(name => {
    try { return fs.readFileSync(path.join(root, '.claude-plugin', name), 'utf8').includes(parts.at(-1)); } catch { return false; }
  });
}

function findSkillDirs(searchRoot, { linkRoot, followOutside }) {
  const found = [];
  const submodules = new Set(missingSubmodules(linkRoot));
  let folders = 0;
  const visit = (dir, real, ancestors, viaOutsideLink) => {
    if (++folders > MAX_FOLDERS) throw new Error(`more than ${MAX_FOLDERS.toLocaleString('en-US')} folders to search. Scan a smaller folder.`);
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (entries.some(e => e.name === '.gitmodules')) for (const s of missingSubmodules(real)) submodules.add(s);
    const skillMd = findSkillMd(dir, entries, [real, linkRoot]);
    if (skillMd) {
      found.push({ dir, skillMd });
      return;
    }
    // Installed skills are often links to a folder elsewhere. Only the linked skill itself is read, not what is around it.
    if (viaOutsideLink || IGNORED_DIRS.has(path.basename(dir)) && dir !== searchRoot) return;
    const chain = new Set(ancestors).add(real);
    for (const entry of entries) {
      const child = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(child, path.join(real, entry.name), chain, false);
      } else if (entry.isSymbolicLink()) {
        const link = resolveLink(child, [linkRoot]);
        if (link.isDirectory && !chain.has(link.real)) visit(child, link.real, chain, false);
        else if (link.outside && !link.broken && followOutside && fs.statSync(link.real).isDirectory()) visit(child, link.real, chain, true);
      }
    }
  };
  visit(searchRoot, realOr(searchRoot), new Set(), false);
  return { found, submodules: [...submodules] };
}

function readSkill({ dir, skillMd }, searchRoot, linkRoot) {
  const isRoot = dir === searchRoot;
  const dirName = path.basename(dir);
  const { files, vendoredDirs, vendoredFiles, vendoredUnread, contentHash } = readSkillFiles(dir, [linkRoot]);
  const rawContent = files.find(f => f.relPath === skillMd)?.text || '';
  const parsed = parseFrontmatter(rawContent);
  const fm = parsed.data;
  const str = v => (typeof v === 'string' ? v.trim() : '');
  const name = str(fm.name) || dirName;
  const relDir = slashes(path.relative(searchRoot, dir)) || '.';
  return {
    dir,
    relDir,
    isRoot,
    // A SKILL.md at the scan root lives in a clone/temp folder whose name is meaningless: label it by skill name.
    folderName: isRoot ? name : dirName,
    skillMdFile: skillMd,
    skillMdPath: path.join(dir, skillMd),
    name,
    description: str(fm.description),
    whenToUse: str(fm.when_to_use),
    disableModelInvocation: str(fm['disable-model-invocation']).toLowerCase() === 'true',
    allowedTools: str(fm['allowed-tools']),
    compatibility: str(fm.compatibility),
    license: str(fm.license),
    hasFrontmatter: parsed.hasFrontmatter,
    frontmatter: fm,
    frontmatterRaw: parsed.frontmatterRaw,
    body: parsed.body,
    rawContent,
    contentHash,
    mirrors: 1,
    mirrorPaths: [relDir],
    variants: [],
    vendoredDirs,
    vendoredFiles,
    vendoredUnread,
    files
  };
}

function fold(canonical, copy, { keepFiles }) {
  canonical.mirrors += copy.mirrors;
  canonical.mirrorPaths.push(...copy.mirrorPaths);
  if (keepFiles) canonical.variants.push(copy);
  canonical.variants.push(...copy.variants);
}

/**
 * Find and read all skills under a path. Returns { skills, gaps }, where gaps are folders that could not be scanned.
 * @param {string} targetPath folder, or a SKILL.md file
 * @param {object} [options]
 * @param {boolean} [options.deduplicateMirrors] fold copies with identical content
 * @param {boolean} [options.dedupByName] also fold differing skills that share a name (their files stay scanned)
 * @param {string} [options.linkRoot] folder that links may point into; found from the target when left out
 * @param {boolean} [options.followOutside] read a skill folder that is linked in from elsewhere (never for a clone)
 */
export function discover(targetPath, { deduplicateMirrors = true, dedupByName = false, linkRoot = null, followOutside = true } = {}) {
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) return { skills: [], gaps: [] };
  const searchRoot = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
  const root = realOr(linkRoot || findLinkRoot(realOr(searchRoot)));
  const { found, submodules } = findSkillDirs(searchRoot, { linkRoot: root, followOutside });

  // Shallowest first, so the representative of a multi-host pack is e.g. skills/x rather than tests/fixtures/.claude/skills/x.
  const depth = f => f.dir.split(path.sep).length;
  found.sort((a, b) => depth(a) - depth(b) || (a.dir < b.dir ? -1 : 1));

  const skills = [];
  const seen = new Map();
  for (const entry of found) {
    const skill = readSkill(entry, searchRoot, root);
    const key = dedupByName ? skill.name : `${skill.name}::${skill.contentHash}`;
    const canonical = deduplicateMirrors || dedupByName ? seen.get(key) : null;
    if (canonical) {
      fold(canonical, skill, { keepFiles: canonical.contentHash !== skill.contentHash });
      continue;
    }
    seen.set(key, skill);
    skills.push(skill);
  }

  const realSearch = realOr(searchRoot);
  const gaps = submodules
    .map(full => ({ full, rel: slashes(path.relative(realSearch, full)) }))
    .filter(s => s.rel && !s.rel.startsWith('..') && !path.isAbsolute(s.rel))
    .map(s => ({ type: 'submodule', path: s.rel, relevant: mayHoldSkills(slashes(path.relative(root, s.full)), root) }));
  return { skills: foldHostVariants(skills), gaps };
}

export function discoverSkills(targetPath, options) {
  return discover(targetPath, options).skills;
}

/**
 * Multi-host packs ship the same skill once per agent (.claude/skills/x, .cursor/skills/x, .codex/skills/x ...),
 * often with small per-host edits, so the SKILL.md hashes differ. An installer puts only one of them in place,
 * so copies that share both the frontmatter name and the folder name are folded into one skill for token and
 * collision math. Every copy is still security-scanned as a skill of its own (see `variants`).
 * Same name in *different* folders is a real shadowing problem and is left for the collision detector.
 */
function foldHostVariants(skills) {
  const byKey = new Map();
  const out = [];
  for (const s of skills) {
    const key = `${s.name}::${s.folderName}`;
    const canonical = byKey.get(key);
    if (canonical) {
      fold(canonical, s, { keepFiles: true });
    } else {
      byKey.set(key, s);
      out.push(s);
    }
  }
  return out;
}

/** The skills a person picked by name (or folder name). No names means all. Throws when a name is not there. */
export function selectSkills(skills, names) {
  if (!names.length) return skills;
  const matches = (s, n) => s.name === n || s.folderName === n;
  const missing = names.filter(n => !skills.some(s => matches(s, n)));
  if (missing.length) {
    const available = skills.map(s => s.name).slice(0, 30).join(', ');
    throw new Error(`skill(s) not found in target: ${missing.join(', ')}. Available: ${available}`);
  }
  return skills.filter(s => names.some(n => matches(s, n)));
}
