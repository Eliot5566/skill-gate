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

const IGNORED_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build']);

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

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;

    if (/^\s+/.test(line) && currentKey) {
      const trimmed = line.trim();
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

    blockMode = null;
    mapParent = null;

    const kv = line.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
    if (!kv) continue;

    const key = kv[1];
    const val = kv[2].trim();
    currentKey = key;

    if (val === '') {
      data[key] = {};
      mapParent = data[key];
    } else if (val === '>' || val === '|-' || val === '|' || val === '>-') {
      data[key] = '';
      blockMode = val;
    } else {
      data[key] = stripQuotes(val);
    }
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

export function isProbablyBinary(filePath, buffer) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext && TEXT_EXTENSIONS.has(ext)) return false;
  if (hasExecutableMagicBytes(buffer)) return true;
  const sampleLen = Math.min(buffer.length, 4096);
  let nulls = 0;
  for (let i = 0; i < sampleLen; i++) {
    if (buffer[i] === 0) nulls++;
  }
  return sampleLen > 0 && nulls / sampleLen > 0.01;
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

function walkFiles(dir, rootDir, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(fullPath, rootDir, out);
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

  for (const skillDir of skillDirs) {
    const skillMdPath = path.join(skillDir, 'SKILL.md');
    const rawContent = fs.readFileSync(skillMdPath, 'utf8');
    const contentHash = crypto
      .createHash('sha256')
      .update(rawContent.replace(/\r\n/g, '\n'))
      .digest('hex')
      .slice(0, 16);

    const parsed = parseFrontmatter(rawContent);
    const folderName = path.basename(skillDir);
    const skillName = typeof parsed.data.name === 'string' && parsed.data.name.trim()
      ? parsed.data.name.trim()
      : folderName;

    const dedupKey = dedupByName ? skillName : `${skillName}::${contentHash}`;
    if ((deduplicateMirrors || dedupByName) && seenKeys.has(dedupKey)) {
      const canonical = seenKeys.get(dedupKey);
      canonical.mirrors = (canonical.mirrors || 1) + 1;
      canonical.mirrorPaths.push(path.relative(searchRoot, skillDir).replace(/\\/g, '/') || '.');
      continue;
    }

    const files = walkFiles(skillDir, skillDir).map(f => {
      let buffer;
      let isBinary = false;
      let isSafeStaticAsset = false;
      let hasExecMagic = false;
      let text = '';
      let sizeBytes = 0;
      let isExecutable = false;
      try {
        const fstat = fs.statSync(f.fullPath);
        sizeBytes = fstat.size;
        isExecutable = Boolean(fstat.mode & 0o111);
        buffer = fs.readFileSync(f.fullPath);
        hasExecMagic = hasExecutableMagicBytes(buffer);
        isBinary = isProbablyBinary(f.fullPath, buffer);
        const ext = path.extname(f.fullPath).toLowerCase();
        if (isBinary && SAFE_STATIC_BINARY_EXTENSIONS.has(ext) && !hasExecMagic && !isExecutable) {
          isSafeStaticAsset = true;
        }
        if (!isBinary) {
          text = buffer.toString('utf8');
        }
      } catch {
        // ignore broken symlink or unreadable file
      }
      return { ...f, sizeBytes, isBinary, isSafeStaticAsset, hasExecMagic, isExecutable, text };
    });

    const skillObj = {
      dir: skillDir,
      folderName,
      skillMdPath,
      name: skillName,
      description: typeof parsed.data.description === 'string' ? parsed.data.description.trim() : '',
      allowedTools: typeof parsed.data['allowed-tools'] === 'string' ? parsed.data['allowed-tools'].trim() : '',
      compatibility: typeof parsed.data.compatibility === 'string' ? parsed.data.compatibility.trim() : '',
      license: typeof parsed.data.license === 'string' ? parsed.data.license.trim() : '',
      hasFrontmatter: parsed.hasFrontmatter,
      frontmatter: parsed.data,
      frontmatterRaw: parsed.frontmatterRaw,
      body: parsed.body,
      rawContent,
      contentHash,
      mirrors: 1,
      mirrorPaths: [path.relative(searchRoot, skillDir).replace(/\\/g, '/') || '.'],
      files
    };

    if (deduplicateMirrors || dedupByName) {
      seenKeys.set(dedupKey, skillObj);
    }
    skills.push(skillObj);
  }

  return skills;
}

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
    candidatePairs.push({
      agents: path.join(cwd, '.agents', 'skills'),
      claude: path.join(cwd, '.claude', 'skills'),
      label: './'
    });
  }

  const seenDirs = new Set();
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

    for (const s of [...agentsSkills, ...claudeSkills]) {
      const real = (() => {
        try { return fs.realpathSync(s.dir); } catch { return s.dir; }
      })();
      if (!seenDirs.has(real)) {
        seenDirs.add(real);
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
          message: `Found ${missingInClaude.length} skill(s) in ${pair.label}.agents/skills missing symlink in ${pair.label}.claude/skills.`
        });
      }
    }
  }

  return { skills, visibilityIssues, searchedPaths };
}
