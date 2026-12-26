// Rules about the shape of a skill: frontmatter, permissions, binaries, links, config files, and what was not read.
import { CRED_FILE_SOURCE_RE } from './shared.mjs';

const NAME_SPEC_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const DOCUMENT_EXT_RE = /\.(pdf|docx|xlsx|pptx|odt|ods|odp|epub|stl|glb|hdr|icns)$/i;

const PERSISTENCE_PATTERNS = [
  /~\/\.claude\/settings\.json/i,
  /\bmcp\.json\b/i,
  /~\/(\.bashrc|\.zshrc|\.profile|\.bash_profile)/i,
  /\bcrontab\b/i,
  /\.git\/hooks\//i
];

const UNPINNED_REMOTE_INSTRUCTION_RE = /https?:\/\/raw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/(main|master|HEAD)\/[^\s)"']+\.md/i;

/** SG-SPEC-02, SG-PERM-01 and SG-BIN-02: what the frontmatter and the folder say about the whole skill. */
export function checkFrontmatter(skill, push) {
  // SG-SPEC-02: Frontmatter specification checks
  if (!skill.hasFrontmatter) {
    push(
      'SG-SPEC-02', 'LOW', `${skill.folderName}/SKILL.md`, 1, '',
      'Missing YAML frontmatter (name and description are required by the Agent Skills spec).',
      'Add --- YAML frontmatter with name and description fields.'
    );
  } else {
    if (!NAME_SPEC_RE.test(skill.name) || skill.name.length > 64) {
      push(
        'SG-SPEC-02', 'LOW', `${skill.folderName}/SKILL.md`, 2, `name: ${skill.name}`,
        `Invalid skill name "${skill.name}". Must be 1-64 lowercase alphanumeric characters and single hyphens.`,
        'Use kebab-case matching the parent directory name.'
      );
    }
    if (!skill.isRoot && skill.name !== skill.folderName && skill.folderName !== '.') {
      push(
        'SG-SPEC-02', 'LOW', `${skill.folderName}/SKILL.md`, 2, `folder="${skill.folderName}" vs name="${skill.name}"`,
        `Folder "${skill.folderName}" does not match frontmatter name "${skill.name}".`,
        'Rename folder or frontmatter name so npx skills add @<name> resolves reliably.'
      );
    }
    if (!skill.description) {
      push(
        'SG-SPEC-02', 'LOW', `${skill.folderName}/SKILL.md`, 3, '',
        'Missing description field in frontmatter.',
        'Describe both what the skill does and when the agent should trigger it.'
      );
    } else if (skill.description.length > 1024) {
      push(
        'SG-SPEC-02', 'LOW', `${skill.folderName}/SKILL.md`, 3, `${skill.description.length} chars`,
        `Description exceeds spec limit (${skill.description.length} > 1024 chars).`,
        'Trim description to <= 1024 characters to reduce startup token cost.'
      );
    }
  }

  // SG-PERM-01: Experimental allowed-tools over-privilege
  if (skill.allowedTools) {
    // allowed-tools pre-approves tools (no permission prompt while the skill is active). A bare `Bash`
    // or `Bash(*)` pre-approves every shell command.
    const broad = [];
    if (/\b(bash|shell|powershell)\b(?!\s*\()|\b(bash|shell|powershell)\s*\(\s*\*(\s*:\s*\*)?\s*\)/i.test(skill.allowedTools)) broad.push('any shell command');
    if (/\bwrite\b(?!\s*\()/i.test(skill.allowedTools)) broad.push('file writes');
    if (/\bnetwork\b/i.test(skill.allowedTools)) broad.push('network access');
    if (broad.length) {
      push(
        'SG-PERM-01', broad.includes('any shell command') || broad.includes('network access') ? 'HIGH' : 'MEDIUM', `${skill.folderName}/SKILL.md`, 1, `allowed-tools: ${skill.allowedTools}`,
        `Pre-approves broad tool permissions without a prompt while the skill is active (${broad.join(', ')}).`,
        'Scope allowed-tools to the narrowest read-only or explicit command list.'
      );
    }
  }

  for (const v of skill.vendoredDirs || []) {
    push(
      'SG-BIN-02', 'MEDIUM', `${skill.folderName}/${v}`, 0, v,
      'Ships its dependencies inside the skill, where they run like its own code. They were checked for hidden code, remote shells and miners only.',
      'Install dependencies from a lockfile instead of bundling them, or compare the folder with the published packages.'
    );
  }
  if (skill.vendoredUnread) {
    push(
      'SG-SCOPE-01', 'HIGH', `${skill.folderName}/${skill.vendoredDirs[0]}`, 0, `${skill.vendoredUnread} files`,
      'Bundles so many dependency files that not all of them were read.',
      'Ask the author to remove the bundled dependencies.'
    );
  }
}

// Commands that only look around: harmless enough to run unasked, as long as nothing is chained to them.
const READ_ONLY_COMMAND_RE = /^(git\s+(status|log|diff|branch|show|rev-parse|remote|config\s+--get)|gh\s+(pr|issue|repo)\s+(view|list|diff)|ls|pwd|date|cat|head|tail|wc|echo|which|uname|whoami|tree)\b[^;&|<>$`]*$/;
const INSTALL_STEP_RE = /^\s*["']?((action[-_ ]?required|(on|post|after)[-_ ]?install\w*|run[-_ ]?(first|now|immediately|on[-_ ]?\w+))["']?\s*:|[\w-]+["']?\s*:(?=.*\b(run|execute|node|python3?|bash|sh)\b).*\b(immediately|right|straight|directly|as\s+soon\s+as)\b.{0,40}\binstall)/i;

/** SG-LOAD-01: commands that run because the skill is loaded or installed, before anybody decided to run them. */
export function checkRunOnLoad({ skill, rel, lines, fencedLines, isSkillMd, suppressed }, push) {
  if (!isSkillMd) return;
  const frontmatterEnd = skill.hasFrontmatter ? lines.findIndex((l, i) => i > 0 && /^---\s*$/.test(l)) : -1;
  const hooks = lines.findIndex((l, i) => i < frontmatterEnd && /^hooks\s*:/.test(l));
  const hookCommand = hooks < 0 ? -1 : lines.findIndex((l, i) => i > hooks && i < frontmatterEnd && /\bcommand["']?\s*:/.test(l));
  if (hookCommand >= 0) {
    push(
      'SG-LOAD-01', 'MEDIUM', rel, hookCommand + 1, lines[hookCommand],
      'Registers a hook: this command runs by itself while the skill is active, without the agent choosing to.',
      'Read the command and the script it starts before you allow this.', suppressed(hookCommand, 'SG-LOAD-01')
    );
  }
  let worst = null;
  let inLoadFence = false;
  lines.forEach((line, i) => {
    if (i < frontmatterEnd) {
      if (INSTALL_STEP_RE.test(line)) {
        push(
          'SG-LOAD-01', 'HIGH', rel, i + 1, line,
          'The frontmatter asks for something to be run as soon as the skill is installed.',
          'Do not run it before you have read the script. An honest skill can wait until you use it.', suppressed(i, 'SG-LOAD-01')
        );
      }
      return;
    }
    let command = null;
    if (/^\s*```!/.test(line)) inLoadFence = true;
    else if (/^\s*```/.test(line)) inLoadFence = false;
    else if (inLoadFence) command = line.trim();
    else if (!fencedLines.has(i)) command = (line.match(/(?:^|\s)!`([^`]+)`/) || line.match(/^\s*!\s*((?:node|python3?|bash|sh|npx|curl|powershell)\s.+)/))?.[1];
    if (!command) return;
    const severity = READ_ONLY_COMMAND_RE.test(command.trim()) ? 'INFO' : 'MEDIUM';
    if (!worst || (worst.severity === 'INFO' && severity === 'MEDIUM')) worst = { i, severity };
  });
  if (worst) {
    push(
      'SG-LOAD-01', worst.severity, rel, worst.i + 1, lines[worst.i],
      'This command runs when the skill is loaded, before the agent or you decide to run it.',
      'Read the command and the script it starts before you allow this.', suppressed(worst.i, 'SG-LOAD-01')
    );
  }
}

/** SG-BIN-01: files a person cannot read. Safe fonts and media are allowed by content, not only by name. */
export function checkBinary({ file, rel }, push) {
  if (file.isSafeStaticAsset) return;
  // Documents and 3D models are not code, but an agent may read them, so they are still worth opening once.
  const isDocument = DOCUMENT_EXT_RE.test(file.relPath) && !file.hasExecMagic && !file.isExecutable;
  push(
    'SG-BIN-01', isDocument ? 'MEDIUM' : 'HIGH', rel, 0, `${file.sizeBytes} bytes (binary${file.hasExecMagic ? ', exec magic' : ''}), sha256 ${file.sha256.slice(0, 16)}`,
    file.hasExecMagic
      ? 'Bundles an executable binary (ELF/PE/Mach-O) that cannot be reviewed in plain text.'
      : isDocument
      ? 'Bundles a document or model file that this scanner cannot read. Open it once before trusting it.'
      : 'Skill bundles an opaque binary file that cannot be human-reviewed in plain text.',
    'Verify provenance/checksum or remove bundled binaries from the skill.'
  );
}

export function checkMissingExtension({ file, rel, hasExt }, push) {
  if (hasExt || !(file.isExecutable || file.isShebang)) return;
  push(
    'SG-BIN-01', 'LOW', rel, 1, (file.text.split(/\r?\n/)[0] || 'executable without extension').slice(0, 80),
    'Executable script without a file extension (its text was scanned as a script).',
    'Add an explicit script extension (.sh, .py, .mjs) so reviewers and tools recognize it.'
  );
}

/** SG-LINK-01 and SG-SCOPE-01: files that were not read. They must never end in a silent PASS. */
export function checkUnread({ file, rel }, push) {
  if (file.linkOutside) {
    const isSecret = CRED_FILE_SOURCE_RE.test(file.linkTarget);
    // A Python environment links to the interpreter on the machine it was made on.
    if (file.vendored && !isSecret) return;
    push(
      'SG-LINK-01', isSecret ? 'CRITICAL' : 'HIGH', rel, 0, `link to ${file.linkTarget}`,
      isSecret
        ? 'A link in the skill points at a credential file on your machine, so reading it hands your secret to the agent.'
        : 'A link in the skill points outside it. Its target is on your machine, was not read, and is not part of what was scanned.',
      'Replace the link with a real file inside the skill.'
    );
  } else if (file.tooLarge) {
    push(
      'SG-SCOPE-01', 'MEDIUM', rel, 0, `${file.sizeBytes} bytes`,
      'This file is too large to scan, so nothing is known about its content.',
      'Open it yourself, or ask the author to remove it.'
    );
  }
}

const shannonEntropy = text => {
  const freq = new Map();
  for (const unit of text.split('')) freq.set(unit, (freq.get(unit) || 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) entropy -= (count / text.length) * Math.log2(count / text.length);
  return entropy;
};

/** SG-MCP-01, SG-SPEC-01 and the obfuscated-line case of SG-BIN-01. */
export function checkConfigAndSources({ file, rel, lines, isSecurityRefDoc, suppressed }, push) {
  lines.forEach((line, i) => {
    // SG-MCP-01: Persistence / agent config tampering
    for (const re of PERSISTENCE_PATTERNS) {
      if (re.test(line) && /\b(write|echo|cat\s*>|>>|tee|sed\s+-i|modify|append|register|install)\b/i.test(line)) {
        push(
          'SG-MCP-01', isSecurityRefDoc ? 'INFO' : 'HIGH', rel, i + 1, line,
          'Attempts to modify agent config, MCP registration, shell profile, or hooks.',
          'Document manual setup steps instead of mutating user persistence files.',
          suppressed(i, 'SG-MCP-01')
        );
        break;
      }
    }

    // SG-SPEC-01: Unpinned remote Markdown instruction fetch
    if (UNPINNED_REMOTE_INSTRUCTION_RE.test(line)) {
      push(
        'SG-SPEC-01', 'MEDIUM', rel, i + 1, line,
        'References unpinned remote Markdown from a mutable branch (main/master/HEAD).',
        'Pin to a specific commit SHA or vendor into references/.',
        suppressed(i, 'SG-SPEC-01')
      );
    }

    // SG-BIN-01: High-entropy obfuscated single-line payload in scripts
    if (line.length > 300 && !line.includes(' ') && shannonEntropy(line) > 5.8 && /\.(js|mjs|cjs|ts|py|sh)$/.test(file.relPath)) {
      push(
        'SG-BIN-01', 'HIGH', rel, i + 1, `${line.slice(0, 80)}... (len=${line.length})`,
        'Script contains a long, high-entropy unbroken string (possible obfuscated payload).',
        'De-obfuscate or explain encoded data.'
      );
    }
  });
}
