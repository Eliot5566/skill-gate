// Reads the files of one skill folder: which are text, which are not, and which could not be read at all.
// Anything that is not read is marked, never dropped, so a scan cannot say PASS about a file it did not see.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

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

// Inside a skill folder everything ships with the skill, so only VCS metadata and caches are skipped.
// Dependencies that ship with the skill run like its own code, so they are read too, but against fewer rules: ordinary
// packages are full of lines that would look odd in a skill. They are kept apart from `files` (see `vendoredFiles`).
const SKILL_SKIP_DIRS = new Set(['.git', '__pycache__']);
const VENDORED_DIRS = new Set(['node_modules', '.venv', 'venv', 'site-packages']);
/** Larger files are reported as not read (SG-SCOPE-01). */
export const MAX_FILE_BYTES = 32 * 1024 * 1024;
/** Bundled dependencies past these limits are reported as not read. */
const MAX_VENDORED_FILES = 20_000;
const MAX_VENDORED_BYTES = 256 * 1024 * 1024;

const slashes = p => p.replace(/\\/g, '/');
const isShebangBuffer = b => b.length >= 2 && b[0] === 0x23 && b[1] === 0x21;

/** Native executable formats (ELF / PE / Mach-O). A `#!` script is readable text and is scanned as code. */
export function hasNativeExecutableMagic(buffer) {
  if (!buffer || buffer.length < 2) return false;
  if (buffer[0] === 0x4d && buffer[1] === 0x5a) return true; // MZ
  if (buffer.length < 4) return false;
  const magic = buffer.readUInt32BE(0);
  return magic === 0x7f454c46 || // ELF
    magic === 0xfeedface || magic === 0xfeedfacf || magic === 0xcffaedfe || magic === 0xcefaedfe; // Mach-O
}

/** UTF-16 is ordinary text to PowerShell and to editors, so it has to be scanned as text too. */
function utf16Encoding(buffer, known) {
  if (buffer.length < 2) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xfe) return 'utf-16le';
  if (buffer[0] === 0xfe && buffer[1] === 0xff) return 'utf-16be';
  if (!known) return null;
  // Without a byte order mark: mostly-ASCII UTF-16 has a null in every second byte.
  const sample = buffer.subarray(0, 4096);
  let even = 0;
  let odd = 0;
  for (let i = 0; i < sample.length; i++) if (sample[i] === 0) i % 2 ? odd++ : even++;
  const half = sample.length / 2;
  if (odd > half * 0.6 && even < half * 0.05) return 'utf-16le';
  if (even > half * 0.6 && odd < half * 0.05) return 'utf-16be';
  return null;
}

/** The text of a file, or null when it is binary. */
export function decodeText(filePath, buffer) {
  const ext = path.extname(filePath).toLowerCase();
  const known = TEXT_EXTENSIONS.has(ext);
  const sample = buffer.subarray(0, 4096);
  let nulls = 0;
  for (const byte of sample) if (byte === 0) nulls++;
  // The extension is the author's word. A program named notes.md is still a program; "MZ" alone can start a sentence.
  if (hasNativeExecutableMagic(buffer) && (!known || nulls > 0)) return null;
  const wide = SAFE_STATIC_BINARY_EXTENSIONS.has(ext) ? null : utf16Encoding(buffer, known);
  if (wide) {
    const even = buffer.subarray(0, buffer.length - (buffer.length % 2));
    return (wide === 'utf-16le' ? even : Buffer.from(even).swap16()).toString('utf16le');
  }
  if (sample.length && nulls / sample.length > 0.01) return null;
  const text = buffer.toString('utf8');
  if (known || !sample.length) return text;
  // Compressed images, audio and archives can have almost no null bytes, but they are never valid UTF-8.
  // (UTF-8 text cut at 4,096 bytes yields at most a few replacement characters.)
  const invalid = (sample.toString('utf8').match(/\uFFFD/g) || []).length;
  return invalid / sample.length > 0.05 ? null : text;
}

const isInside = (root, target) => target === root || target.startsWith(root.endsWith(path.sep) ? root : root + path.sep);

/**
 * Where a symbolic link leads: { real, isDirectory } inside one of the allowed roots, { outside: true } when it leaves
 * them, or { broken: true }. Installers copy what an inside link points at, so it must be scanned. A link that leaves
 * the skill could point at the user's own files, so its content is never opened.
 */
export function resolveLink(fullPath, roots) {
  let real;
  try {
    real = fs.realpathSync(fullPath);
  } catch {
    // The target does not exist here, but a link to /home/someone/.ssh may well exist on another machine.
    let target;
    try { target = path.resolve(fs.realpathSync(path.dirname(fullPath)), fs.readlinkSync(fullPath)); } catch { return { broken: true }; }
    return { broken: true, outside: !roots.some(r => isInside(r, target)) };
  }
  const root = roots.find(r => isInside(r, real));
  if (!root || path.relative(root, real).split(path.sep).some(part => part.toLowerCase() === '.git')) return { outside: true, real };
  try { return { real, isDirectory: fs.statSync(real).isDirectory() }; } catch { return { broken: true }; }
}

function walk(dir, realDir, ctx, ancestors, vendored = false) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    ctx.found.push({ fullPath: dir, relPath: slashes(path.relative(ctx.top, dir)), unreadable: true, vendored });
    return;
  }
  const chain = new Set(ancestors).add(realDir);
  for (const entry of entries) {
    if (SKILL_SKIP_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    const relPath = slashes(path.relative(ctx.top, fullPath));
    let isDirectory = entry.isDirectory();
    let real = path.join(realDir, entry.name);
    if (entry.isSymbolicLink()) {
      const link = resolveLink(fullPath, ctx.roots);
      if (link.broken || link.outside) {
        let linkTarget = '';
        try { linkTarget = slashes(fs.readlinkSync(fullPath)); } catch { /* reported without its target */ }
        ctx.found.push({ fullPath, relPath, isSymlink: true, unreadable: true, linkOutside: Boolean(link.outside), linkTarget, vendored });
        continue;
      }
      ({ real, isDirectory } = link);
      if (isDirectory && chain.has(real)) continue; // a loop: these files are already in the list
    } else if (!isDirectory && !entry.isFile()) continue;
    if (!isDirectory) {
      ctx.found.push({ fullPath, relPath, isSymlink: entry.isSymbolicLink(), vendored });
    } else {
      const isVendoredRoot = !vendored && VENDORED_DIRS.has(entry.name);
      if (isVendoredRoot) ctx.vendored.push(relPath);
      walk(fullPath, real, ctx, chain, vendored || isVendoredRoot);
    }
  }
}

/** Read one file from the list. Bundled dependencies are read again when they are scanned, so their text is not kept. */
export function readOne(f) {
  const file = {
    ...f, sizeBytes: 0, isBinary: false, isSafeStaticAsset: false, hasExecMagic: false, isShebang: false, isExecutable: false, text: ''
  };
  if (f.unreadable) return { file, content: f.linkTarget || '' };
  try {
    const stat = fs.statSync(f.fullPath);
    file.sizeBytes = stat.size;
    file.isExecutable = Boolean(stat.mode & 0o111);
    if (stat.size > MAX_FILE_BYTES) return { file: { ...file, unreadable: true, tooLarge: true }, content: String(stat.size) };
    const buffer = fs.readFileSync(f.fullPath);
    const text = decodeText(f.fullPath, buffer);
    file.isBinary = text === null;
    file.hasExecMagic = file.isBinary && hasNativeExecutableMagic(buffer);
    file.isShebang = isShebangBuffer(buffer);
    if (file.isBinary) {
      file.sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
      file.isSafeStaticAsset = SAFE_STATIC_BINARY_EXTENSIONS.has(path.extname(f.fullPath).toLowerCase()) && !file.hasExecMagic && !file.isExecutable;
    } else {
      file.text = text;
    }
    return { file, content: file.isBinary ? buffer : text.replace(/\r\n/g, '\n') };
  } catch {
    return { file: { ...file, unreadable: true }, content: '' };
  }
}

/**
 * Every file of a skill folder, with links inside `roots` followed.
 * contentHash covers each file, not just SKILL.md: a copy with the same SKILL.md but a different script must still be
 * scanned. Lengths are hashed too, so two different folders cannot be arranged to look like one.
 * Bundled dependencies come back as `vendoredFiles`, without their text; `vendoredUnread` counts those over the limits.
 */
export function readSkillFiles(skillDir, roots) {
  let realDir = skillDir;
  try { realDir = fs.realpathSync(skillDir); } catch { /* keep the path as given */ }
  const ctx = { top: skillDir, roots: [realDir, ...roots], found: [], vendored: [] };
  walk(skillDir, realDir, ctx, new Set());
  ctx.found.sort((a, b) => (a.relPath < b.relPath ? -1 : 1));
  const hash = crypto.createHash('sha256');
  const files = [];
  const vendoredFiles = [];
  let vendoredBytes = 0;
  let vendoredUnread = 0;
  for (const f of ctx.found) {
    if (f.vendored && !f.unreadable && (vendoredFiles.length >= MAX_VENDORED_FILES || vendoredBytes >= MAX_VENDORED_BYTES)) {
      vendoredUnread++;
      hash.update(`${Buffer.byteLength(f.relPath)}:${f.relPath}?`);
      continue;
    }
    const { file, content } = readOne(f);
    hash.update(`${Buffer.byteLength(f.relPath)}:${f.relPath}${file.unreadable ? 'x' : ''}${Buffer.byteLength(content)}:`).update(content);
    if (f.vendored) {
      vendoredFiles.push({ ...file, text: '' });
      vendoredBytes += file.sizeBytes;
    } else {
      files.push(file);
    }
  }
  return { files, vendoredDirs: ctx.vendored, vendoredFiles, vendoredUnread, contentHash: hash.digest('hex') };
}
