// Runs every security rule on one skill. The rules live in src/rules/, one file per kind of problem.
import { readOne } from './files.mjs';
import { scanBehaviors } from './rules/behaviors.mjs';
import { checkHiddenComments, checkInvisibleUnicode } from './rules/hidden-text.mjs';
import { checkOverrides } from './rules/override.mjs';
import { checkEncodedPayloads, checkRemoteExec } from './rules/remote-exec.mjs';
import { checkExfiltration, checkSecretStores } from './rules/secrets.mjs';
import { SCRIPT_EXT_RE, SECURITY_DOMAIN_RE, getSuppressedRules } from './rules/shared.mjs';
import { checkBinary, checkConfigAndSources, checkFrontmatter, checkMissingExtension, checkRunOnLoad, checkUnread } from './rules/structure.mjs';

const SEVERITY_WEIGHT = {
  CRITICAL: 40,
  HIGH: 20,
  MEDIUM: 8,
  LOW: 2,
  INFO: 0
};

// Tests and fixtures quote hostile input on purpose. They are not part of what a skill tells the agent to do, so a
// CRITICAL there becomes HIGH, unless SKILL.md points at the file. The author picks the path, so it never goes lower.
const TEST_PATH_RE = /(^|\/)(tests?|__tests__|specs?|fixtures|testdata|evals?)\/|[._-](test|spec)s?\.[a-z]+$|(^|\/)test_[^/]+$/i;
function isUnreferencedTestFile(file, skillText) {
  if (/(^|\/)SKILL\.md$/i.test(file.relPath) || !TEST_PATH_RE.test(file.relPath)) return false;
  if (skillText.includes(file.relPath.split('/').pop())) return false;
  // "Run everything in tests/" points at the file too.
  const dir = file.relPath.match(/(?:^|\/)(tests?|__tests__|specs?|fixtures|testdata|evals?)\//i);
  return !dir || !new RegExp(`(^|[^\\w-])${dir[1]}/`, 'i').test(skillText);
}

function checkBehaviors({ file, rel, isScriptFile, isMarkdownDoc, isSkillMd, fencedLines, isSecurityDomainSkill, suppressed }, push) {
  const hits = scanBehaviors(file, {
    isScript: isScriptFile, isMarkdown: isMarkdownDoc, isSkillMd, fenced: fencedLines, securitySkill: isSecurityDomainSkill
  });
  for (const h of hits) push(h.ruleId, h.severity, rel, h.line, h.evidence, h.message, h.remediation, suppressed(h.line - 1, h.ruleId));
}

const TEXT_RULES = [
  checkMissingExtension, checkRunOnLoad, checkBehaviors, checkHiddenComments, checkEncodedPayloads, checkInvisibleUnicode,
  checkOverrides, checkRemoteExec, checkConfigAndSources, checkSecretStores, checkExfiltration
];

/** Fenced code blocks in Markdown: rendered as visible text, and quoted payloads inside them are data. */
function findFencedLines(lines) {
  const fenced = new Set();
  let inFence = false;
  lines.forEach((l, idx) => {
    if (/^\s*(```|~~~)/.test(l)) { inFence = !inFence; fenced.add(idx); return; }
    if (inFence) fenced.add(idx);
  });
  return fenced;
}

/** Python docstrings are prose, not code: triple-quote blocks count as comments. */
function findDocstringLines(lines) {
  const docstring = new Set();
  let inDoc = false;
  lines.forEach((l, idx) => {
    const n = (l.match(/"""|'''/g) || []).length;
    if (inDoc || n > 0 && /^\s*[rRbBuU]?("""|''')/.test(l)) docstring.add(idx);
    if (n % 2 === 1) inDoc = !inDoc;
  });
  return docstring;
}

/** What the rules need to know about one file, worked out once. */
function describeFile(skill, file, isSecurityDomainSkill) {
  const { relPath, text } = file;
  const rel = `${skill.folderName}/${relPath}`;
  if (file.unreadable || file.isBinary) return { skill, file, rel };
  const lines = text.split(/\r?\n/);
  const isMarkdownDoc = /\.mdx?(\.tmpl)?$/i.test(relPath);
  // Payload lists in .json/.yaml/.txt are reference material too. SKILL.md-style context rules apply to them.
  const isDataFile = /\.(json|ya?ml|txt|csv)$/i.test(relPath);
  const hasExt = /\.[A-Za-z0-9]+$/.test(relPath.split('/').pop());
  const isScript = SCRIPT_EXT_RE.test(relPath) || file.isShebang;
  const hasIgnores = /skill-gate-ignore/i.test(text);
  return {
    skill, file, rel, lines, hasExt, isMarkdownDoc, isDataFile, isSecurityDomainSkill, isScript,
    isSkillMd: /(^|\/)SKILL\.md$/i.test(relPath),
    isSecurityRefDoc: (isMarkdownDoc || (isDataFile && isSecurityDomainSkill)) && (isSecurityDomainSkill || SECURITY_DOMAIN_RE.test(relPath)),
    // An SVG or HTML file with a script or event handler runs code when it is opened.
    isScriptFile: SCRIPT_EXT_RE.test(relPath) || (/\.(svg|html?)$/i.test(relPath) && /<script\b|\son\w+\s*=/i.test(text)) || ((file.isExecutable || file.isShebang) && !hasExt),
    isPowerShell: /\.psm?1$/i.test(relPath),
    isShellLike: !isScript || /\.(sh|bash|zsh|fish)$/i.test(relPath) || /^#!.*\b(ba|z)?sh\b/.test(text),
    fencedLines: isMarkdownDoc ? findFencedLines(lines) : new Set(),
    docstringLines: /\.py$/.test(relPath) ? findDocstringLines(lines) : new Set(),
    /** True when line `i` carries a skill-gate-ignore comment for this rule. */
    suppressed: (i, ruleId) => hasIgnores && getSuppressedRules(lines[i] || '').has(ruleId)
  };
}

// Text in a package that no program loads as code.
const VENDORED_DOC_RE = /\.(mdx?|markdown|json|map|css|scss|less|d\.[cm]?ts|ya?ml|lock)$/i;
const VENDORED_RULE_RE = /^SG-(EXEC|MINE)-/;

/**
 * Dependencies that ship with the skill. Ordinary packages start programs, read the environment and use the network, so
 * only the rules that they do not trip over are used: hidden code that is decoded and run, remote shells and miners.
 */
function scanVendoredFiles(skill, isSecurityDomainSkill, push) {
  let programs = 0;
  let firstProgram = null;
  for (const listed of skill.vendoredFiles) {
    if (listed.unreadable) {
      checkUnread(describeFile(skill, listed, isSecurityDomainSkill), push);
      continue;
    }
    if (listed.isBinary) {
      if (listed.hasExecMagic && !programs++) firstProgram = listed;
      continue;
    }
    if (VENDORED_DOC_RE.test(listed.relPath)) continue;
    const ctx = describeFile(skill, readOne(listed).file, isSecurityDomainSkill);
    if (ctx.file.unreadable || ctx.file.isBinary) continue;
    const report = (ruleId, severity, line, evidence, message, remediation) =>
      push(ruleId, severity, ctx.rel, line, evidence, `In a bundled dependency: ${message}`, remediation);
    const hits = scanBehaviors(ctx.file, { isScript: true, isMarkdown: false, isSkillMd: false, fenced: ctx.fencedLines, securitySkill: false });
    for (const h of hits) {
      if (!VENDORED_RULE_RE.test(h.ruleId) || (h.severity !== 'CRITICAL' && h.ruleId !== 'SG-EXEC-02')) continue;
      // In JavaScript a bare `exec(` is mostly a regular expression at work.
      const isRegexExec = /\.[cm]?[jt]s$/i.test(ctx.rel) && /(?<![.\w$])exec\s*\(/.test(h.evidence);
      const isProof = h.certain && h.ruleId !== 'SG-EXEC-03' && !isRegexExec;
      report(h.ruleId, h.severity === 'CRITICAL' && !isProof ? 'HIGH' : h.severity, h.line, h.evidence, h.message, h.remediation);
    }
    checkEncodedPayloads(ctx, (ruleId, severity, rel, line, evidence, message, remediation) => {
      // Inline source maps are base64 JSON that holds the original source, with every word in it.
      if (severity === 'CRITICAL' && !/^decoded base64: \{"version":3,/.test(evidence)) report(ruleId, 'HIGH', line, evidence, message, remediation);
    });
  }
  if (programs) {
    push(
      'SG-BIN-01', 'HIGH', `${skill.folderName}/${firstProgram.relPath}`, 0, `${programs} program file(s)`,
      'The bundled dependencies contain compiled programs that cannot be reviewed in plain text.',
      'Install dependencies from a lockfile instead of bundling them.'
    );
  }
}

/**
 * Run the static security rules across all files of a parsed skill.
 * @param {object} skill from discoverSkills
 * @param {{honorIgnores?: boolean}} [options] honorIgnores: false ignores skill-gate-ignore comments
 */
export function scanSkillSecurity(skill, { honorIgnores = true } = {}) {
  const findings = [];
  const isSecurityDomainSkill = SECURITY_DOMAIN_RE.test(`${skill.name} ${skill.description}`);

  const push = (ruleId, severity, file, line, evidence, message, remediation, suppressed = false, unsuppressible = false) => {
    findings.push({
      ruleId,
      severity,
      skill: skill.name,
      file,
      line,
      evidence: (evidence || '').trim().slice(0, 140),
      message,
      remediation,
      suppressed: honorIgnores && !unsuppressible && severity !== 'CRITICAL' ? suppressed : false
    });
  };

  checkFrontmatter(skill, push);
  for (const file of skill.files) {
    const ctx = describeFile(skill, file, isSecurityDomainSkill);
    if (file.unreadable) checkUnread(ctx, push);
    else if (file.isBinary) checkBinary(ctx, push);
    else for (const rule of TEXT_RULES) rule(ctx, push);
  }
  if (skill.vendoredFiles.length) scanVendoredFiles(skill, isSecurityDomainSkill, push);

  const skillText = skill.rawContent || '';
  const testFiles = new Set([...skill.files, ...skill.vendoredFiles].filter(f => isUnreferencedTestFile(f, skillText)).map(f => `${skill.folderName}/${f.relPath}`));
  for (const f of findings) {
    // Hidden text in documents and encoded payloads stay CRITICAL wherever they are.
    if (f.severity !== 'CRITICAL' || (f.ruleId === 'SG-INJ-01' && !SCRIPT_EXT_RE.test(f.file)) || f.evidence.startsWith('decoded base64') || !testFiles.has(f.file)) continue;
    f.severity = 'HIGH';
    f.message = `In a test or fixture file: ${f.message} Review that it is only test data.`;
  }

  return findings;
}

/**
 * Trust score: 100 minus a weight per distinct problem. Repeats of the same rule inside one skill
 * (e.g. six helper scripts without an extension, or one link pattern used five times) count once at
 * their highest severity, so a large but benign pack is not driven to 0 by repetition.
 * LOW findings cost at most 10 points in total. Any active CRITICAL caps the score at 39.
 */
export function computeTrustScore(findings) {
  let score = 100;
  let hasActiveCritical = false;
  const worst = new Map();

  for (const f of findings) {
    if (f.suppressed) continue;
    if (f.severity === 'CRITICAL') hasActiveCritical = true;
    const key = `${f.skill}::${f.ruleId}`;
    const w = SEVERITY_WEIGHT[f.severity] || 0;
    if (!worst.has(key) || w > worst.get(key)) worst.set(key, w);
  }
  // LOW findings are spec hygiene (name/folder mismatch, long description), not trust: they cost at most 10 points.
  let low = 0;
  for (const w of worst.values()) {
    if (w === SEVERITY_WEIGHT.LOW) low += w;
    else score -= w;
  }
  score -= Math.min(low, 10);

  score = Math.max(0, Math.min(100, score));
  if (hasActiveCritical && score > 39) score = 39;
  return score;
}
