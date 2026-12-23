import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';

const TEXT_EXTENSIONS = new Set([
  '.md', '.markdown', '.txt', '.yaml', '.yml', '.json', '.toml',
  '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx',
  '.py', '.sh', '.bash', '.zsh', '.fish', '.ps1', '.bat', '.rb',
  '.go', '.rs', '.sql', '.csv', '.tsv', '.xml', '.html', '.css'
]);

export const SAFE_STATIC_BINARY_EXTENSIONS = new Set([
  '.ttf', '.otf', '.woff', '.woff2',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.avif',
  '.mp3', '.wav', '.ogg', '.m4a', '.flac',
  '.mp4', '.mov', '.webm'
]);

// Folders skipped while *locating* skills in a repo.
const IGNORED_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build']);
// Inside a skill folder everything ships with the skill, so only VCS metadata and caches are skipped.
// Vendored dependency trees are too large to scan line by line; they are reported instead (SG-BIN-02).
const SKILL_SKIP_DIRS = new Set(['.git', '__pycache__']);
export const VENDORED_DIRS = new Set(['node_modules', '.venv', 'venv', 'site-packages']);

export function parseFrontmatter(content) {
  const normalized = content.replace(/^\uFEFF/, '');
  const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) {
    return { data: {}, body: normalized, frontmatterRaw: '', hasFrontmatter: false };
  }
  const frontmatterRaw = match[1];
  const body = match[2];
  const data = {};
  const lines = frontmatterRaw.split(/\r?\n/);

  let currentKey = null;
  let blockMode = null;
  let mapParent = null;
  let pendingEmpty = false; // `key:` with an empty value; the next indented line decides map / list / plain scalar

  for (const line of lines) {
    if (!line.trim() || (line.trim().startsWith('#') && !blockMode)) continue;

    if (/^\s+/.test(line) && currentKey) {
      const trimmed = line.trim();
      if (pendingEmpty) {
        pendingEmpty = false;
        if (/^-(\s|$)/.test(trimmed)) {
          data[currentKey] = [];
          blockMode = 'list';
        } else if (/^([A-Za-z0-9_.-]+):(\s|$)/.test(trimmed)) {
          data[currentKey] = {};
          mapParent = data[currentKey];
        } else {
          // YAML plain multi-line scalar: `description:` followed by indented prose
          data[currentKey] = '';
          blockMode = 'plain';
        }
      }
      if (blockMode === 'list') {
        const item = trimmed.replace(/^-\s*/, '');
        if (Array.isArray(data[currentKey]) && item) data[currentKey].push(stripQuotes(item));
        continue;
      }
      if (blockMode) {
        data[currentKey] = (data[currentKey] ? data[currentKey] + ' ' : '') + trimmed;
        continue;
      }
      const kv = trimmed.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
      if (kv && mapParent) {
        mapParent[kv[1]] = stripQuotes(kv[2]);
        continue;
      }
      if (typeof data[currentKey] === 'string') {
        data[currentKey] = (data[currentKey] + ' ' + trimmed).trim();
      }
      continue;
    }

    if (pendingEmpty) data[currentKey] = {};
    pendingEmpty = false;
    blockMode = null;
    mapParent = null;

    const kv = line.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
    if (!kv) continue;

    const key = kv[1];
    const val = kv[2].trim();
    currentKey = key;

    if (val === '') {
      data[key] = {};
      pendingEmpty = true;
    } else if (/^[>|][+-]?$/.test(val)) {
      data[key] = '';
      blockMode = val;
    } else {
      data[key] = stripQuotes(val);
    }
  }

  // Lists such as `allowed-tools:\n  - Bash\n  - Read` are exposed as a comma-separated string.
  for (const [k, v] of Object.entries(data)) {
    if (Array.isArray(v)) data[k] = v.join(', ');
  }

  return { data, body, frontmatterRaw, hasFrontmatter: true };
}

function stripQuotes(s) {
  const t = s.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

export function hasExecutableMagicBytes(buffer) {
  if (!buffer || buffer.length < 2) return false;
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) return true;
  if (buffer[0] === 0x4d && buffer[1] === 0x5a) return true;
  if (buffer.length >= 4) {
    const isMachO =
      (buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && (buffer[3] === 0xce || buffer[3] === 0xcf)) ||
      (buffer[0] === 0xcf && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe) ||
      (buffer[0] === 0xce && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe);
    if (isMachO) return true;
  }
  if (buffer[0] === 0x23 && buffer[1] === 0x21) return true;
  return false;
}

/** Native executable formats (ELF / PE / Mach-O). A `#!` script is readable text and is scanned as code. */
export function hasNativeExecutableMagic(buffer) {
  return hasExecutableMagicBytes(buffer) && !(buffer[0] === 0x23 && buffer[1] === 0x21);
}

export function isProbablyBinary(filePath, buffer) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext && TEXT_EXTENSIONS.has(ext)) return false;
  if (hasNativeExecutableMagic(buffer)) return true;
  const sample = buffer.subarray(0, 4096);
  if (sample.length === 0) return false;
  let nulls = 0;
  for (const byte of sample) if (byte === 0) nulls++;
  if (nulls / sample.length > 0.01) return true;
  // Compressed images, audio and archives can have almost no null bytes, but they are never valid UTF-8.
  // (UTF-8 text cut at 4,096 bytes yields at most a few replacement characters.)
  const invalid = (sample.toString('utf8').match(/\uFFFD/g) || []).length;
  return invalid / sample.length > 0.05;
}

export function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function walkFiles(dir, rootDir, out = [], vendored = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (SKILL_SKIP_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (VENDORED_DIRS.has(entry.name)) {
        vendored.push(path.relative(rootDir, fullPath).replace(/\\/g, '/'));
        continue;
      }
      walkFiles(fullPath, rootDir, out, vendored);
    } else if (entry.isFile() || entry.isSymbolicLink()) {
      out.push({
        fullPath,
        relPath: path.relative(rootDir, fullPath).replace(/\\/g, '/'),
        isSymlink: entry.isSymbolicLink()
      });
    }
  }
  return out;
}

/**
 * Recursively find all skill directories (directories containing SKILL.md).
 * Supports exact SHA-256 mirror dedup and optional name-based dedup (--dedup-by-name).
 */
export function discoverSkills(targetPath, { deduplicateMirrors = true, dedupByName = false } = {}) {
  const absTarget = path.resolve(targetPath);
  if (!fs.existsSync(absTarget)) return [];

  const stat = fs.statSync(absTarget);
  const searchRoot = stat.isDirectory() ? absTarget : path.dirname(absTarget);

  const skillDirs = new Set();
  function findDirs(dir, depth = 0) {
    if (depth > 6) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const hasSkillMd = entries.some(e => e.isFile() && e.name === 'SKILL.md');
    if (hasSkillMd) {
      skillDirs.add(dir);
      return;
    }
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      if (entry.isDirectory() || entry.isSymbolicLink()) {
        findDirs(path.join(dir, entry.name), depth + 1);
      }
    }
  }

  findDirs(searchRoot);

  const skills = [];
  const seenKeys = new Map();

  // Shallowest first, so the representative of a multi-host pack is e.g. skills/x rather than tests/fixtures/.claude/skills/x.
  const orderedDirs = [...skillDirs].sort((a, b) => a.split(path.sep).length - b.split(path.sep).length || (a < b ? -1 : 1));
  for (const skillDir of orderedDirs) {
    const skillMdPath = path.join(skillDir, 'SKILL.md');
    const rawContent = fs.readFileSync(skillMdPath, 'utf8');
    const parsed = parseFrontmatter(rawContent);
    const isRoot = skillDir === searchRoot;
    const dirName = path.basename(skillDir);
    const skillName = typeof parsed.data.name === 'string' && parsed.data.name.trim()
      ? parsed.data.name.trim()
      : dirName;
    // A SKILL.md at the scan root lives in a clone/temp folder whose name is meaningless: label it by skill name.
    const folderName = isRoot ? skillName : dirName;
    const relDir = path.relative(searchRoot, skillDir).replace(/\\/g, '/') || '.';

    const vendoredDirs = [];
    const files = walkFiles(skillDir, skillDir, [], vendoredDirs).map(f => {
      let buffer;
      let isBinary = false;
      let isSafeStaticAsset = false;
      let hasExecMagic = false;
      let isShebang = false;
      let text = '';
      let sizeBytes = 0;
      let isExecutable = false;
      let unreadable = false;
      try {
        const fstat = fs.statSync(f.fullPath);
        sizeBytes = fstat.size;
        isExecutable = Boolean(fstat.mode & 0o111);
        buffer = fs.readFileSync(f.fullPath);
        hasExecMagic = hasNativeExecutableMagic(buffer);
        isShebang = buffer.length >= 2 && buffer[0] === 0x23 && buffer[1] === 0x21;
        isBinary = isProbablyBinary(f.fullPath, buffer);
        const ext = path.extname(f.fullPath).toLowerCase();
        if (isBinary && SAFE_STATIC_BINARY_EXTENSIONS.has(ext) && !hasExecMagic && !isExecutable) {
          isSafeStaticAsset = true;
        }
        if (!isBinary) {
          text = buffer.toString('utf8');
        }
      } catch {
        unreadable = true; // broken symlink or no permission: reported in the scan coverage
      }
      return { ...f, buffer, sizeBytes, isBinary, isSafeStaticAsset, hasExecMagic, isShebang, isExecutable, unreadable, text };
    });

    // Mirror identity covers every file in the skill folder, not just SKILL.md: a mirror with an
    // identical SKILL.md but a different script must still be scanned.
    const hash = crypto.createHash('sha256');
    for (const f of [...files].sort((a, b) => (a.relPath < b.relPath ? -1 : 1))) {
      hash.update(f.relPath).update('\0');
      hash.update(f.isBinary ? (f.buffer || Buffer.alloc(0)) : f.text.replace(/\r\n/g, '\n')).update('\0');
    }
    const contentHash = hash.digest('hex').slice(0, 16);
    for (const f of files) delete f.buffer;

    const dedupKey = dedupByName ? skillName : `${skillName}::${contentHash}`;
    if ((deduplicateMirrors || dedupByName) && seenKeys.has(dedupKey)) {
      const canonical = seenKeys.get(dedupKey);
      canonical.mirrors = (canonical.mirrors || 1) + 1;
      canonical.mirrorPaths.push(relDir);
      if (dedupByName && canonical.contentHash !== contentHash) {
        // --dedup-by-name folds differing copies for token/collision math, but their files are still security-scanned.
        canonical.variants.push({ relDir, files, folderName });
      }
      continue;
    }

    const fm = parsed.data;
    const str = v => (typeof v === 'string' ? v.trim() : '');
    const skillObj = {
      dir: skillDir,
      relDir,
      isRoot,
      folderName,
      skillMdPath,
      name: skillName,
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
      files
    };

    if (deduplicateMirrors || dedupByName) {
      seenKeys.set(dedupKey, skillObj);
    }
    skills.push(skillObj);
  }

  return foldHostVariants(skills);
}

/**
 * Multi-host packs ship the same skill once per agent (.claude/skills/x, .cursor/skills/x, .codex/skills/x ...),
 * often with small per-host edits, so the SKILL.md hashes differ. An installer puts only one of them in place,
 * so copies that share both the frontmatter name and the folder name are folded into one skill for token and
 * collision math. Every copy's files are still security-scanned (see `variants`).
 * Same name in *different* folders is a real shadowing problem and is left for the collision detector.
 */
function foldHostVariants(skills) {
  const byKey = new Map();
  const out = [];
  for (const s of skills) {
    const key = `${s.name}::${s.folderName}`;
    const canonical = byKey.get(key);
    if (!canonical) {
      byKey.set(key, s);
      out.push(s);
      continue;
    }
    canonical.mirrors += s.mirrors;
    canonical.mirrorPaths.push(...s.mirrorPaths);
    canonical.variants.push({ relDir: s.relDir, files: s.files, folderName: s.folderName }, ...s.variants);
  }
  return out;
}

const OTHER_AGENT_HOSTS = ['.codex', '.cursor', '.gemini'];

export function inspectLocalFleet({ scope = 'all', customFleetDir = null } = {}) {
  if (customFleetDir) {
    return {
      skills: discoverSkills(customFleetDir),
      visibilityIssues: [],
      searchedPaths: [path.resolve(customFleetDir)]
    };
  }

  const home = os.homedir();
  const cwd = process.cwd();
  const candidatePairs = [];

  if (scope === 'global' || scope === 'all') {
    candidatePairs.push({
      agents: path.join(home, '.agents', 'skills'),
      claude: path.join(home, '.claude', 'skills'),
      label: '~/'
    });
  }
  if (scope === 'project' || scope === 'all') {
    // Claude Code loads project skills from the start directory and every parent up to the repository root.
    for (const dir of projectDirsUpToRepoRoot(cwd, home)) {
      const rel = path.relative(cwd, dir).replace(/\\/g, '/');
      candidatePairs.push({
        agents: path.join(dir, '.agents', 'skills'),
        claude: path.join(dir, '.claude', 'skills'),
        label: rel ? `${rel}/` : './'
      });
    }
  }

  const seenDirs = new Set();
  const seenContent = new Set();
  const skills = [];
  const visibilityIssues = [];
  const searchedPaths = [];

  for (const pair of candidatePairs) {
    const agentsExists = fs.existsSync(pair.agents);
    const claudeExists = fs.existsSync(pair.claude);
    if (agentsExists) searchedPaths.push(pair.agents);
    if (claudeExists) searchedPaths.push(pair.claude);

    const agentsSkills = agentsExists ? discoverSkills(pair.agents) : [];
    const claudeSkills = claudeExists ? discoverSkills(pair.claude) : [];
    const claudeNames = new Set(claudeSkills.map(s => s.folderName));
    // Claude Code loads only .claude/skills; .agents/skills is read by Codex, Cursor, Gemini CLI, Copilot.
    for (const s of claudeSkills) s.claudeVisible = true;
    for (const s of agentsSkills) s.claudeVisible = claudeNames.has(s.folderName);

    for (const s of [...agentsSkills, ...claudeSkills]) {
      const real = (() => {
        try { return fs.realpathSync(s.dir); } catch { return s.dir; }
      })();
      // Symlinked installs share a realpath; copied installs (e.g. Windows without symlink rights) share content.
      const contentKey = `${pair.label}::${s.name}::${s.contentHash}`;
      if (!seenDirs.has(real) && !seenContent.has(contentKey)) {
        seenDirs.add(real);
        seenContent.add(contentKey);
        skills.push(s);
      }
    }

    if (agentsExists) {
      const missingInClaude = agentsSkills.filter(s => !claudeNames.has(s.folderName));
      if (missingInClaude.length > 0) {
        visibilityIssues.push({
          scope: pair.label,
          count: missingInClaude.length,
          names: missingInClaude.map(s => s.name),
          message: `${missingInClaude.length} skill(s) in ${pair.label}.agents/skills have no copy or symlink in ${pair.label}.claude/skills, so Claude Code will not load them (Codex, Cursor, Gemini CLI and Copilot read .agents/skills directly): ${missingInClaude.map(s => s.name).slice(0, 8).join(', ')}${missingInClaude.length > 8 ? ', ...' : ''}.`
        });
      }
    }
  }

  // Folders only other agents load: Codex (~/.codex/skills, including its bundled .system skills), Cursor, Gemini CLI.
  const otherAgentDirs = [];
  if (scope === 'global' || scope === 'all') {
    for (const host of OTHER_AGENT_HOSTS) otherAgentDirs.push(path.join(home, host, 'skills'));
  }
  if (scope === 'project' || scope === 'all') {
    for (const dir of projectDirsUpToRepoRoot(cwd, home)) {
      for (const host of OTHER_AGENT_HOSTS) otherAgentDirs.push(path.join(dir, host, 'skills'));
    }
  }
  const seenCopies = new Set(skills.map(s => `${s.name}::${s.contentHash}`));
  for (const agentDir of otherAgentDirs) {
    if (!fs.existsSync(agentDir)) continue;
    searchedPaths.push(agentDir);
    for (const s of discoverSkills(agentDir)) {
      const real = (() => {
        try { return fs.realpathSync(s.dir); } catch { return s.dir; }
      })();
      // The same skill copied into several agents' folders is one skill, not a collision with itself.
      const copyKey = `${s.name}::${s.contentHash}`;
      if (seenDirs.has(real) || seenCopies.has(copyKey)) continue;
      seenDirs.add(real);
      seenCopies.add(copyKey);
      s.claudeVisible = false;
      skills.push(s);
    }
  }

  return { skills, visibilityIssues, searchedPaths };
}

function projectDirsUpToRepoRoot(cwd, home) {
  const dirs = [];
  let dir = path.resolve(cwd);
  for (let i = 0; i < 40; i++) {
    if (dir !== path.resolve(home)) dirs.push(dir);
    if (fs.existsSync(path.join(dir, '.git'))) break;
    const parent = path.dirname(dir);
    if (parent === dir || dir === path.resolve(home)) {
      // Not inside a repository: only the start directory counts.
      return dirs.slice(0, 1);
    }
    dir = parent;
  }
  return dirs;
}
