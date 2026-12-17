import { shannonEntropy } from './parser.mjs';

const SEVERITY_WEIGHT = {
  CRITICAL: 40,
  HIGH: 20,
  MEDIUM: 8,
  LOW: 2,
  INFO: 0
};

const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/u;
// A ZWJ (U+200D) that joins two emoji (e.g. 👩‍💻, 🏳️‍🌈) is a visible glyph, not hidden text.
// Unicode tag characters (U+E0020-E007F) are only legitimate inside a flag tag sequence
// (🏴 + tags + U+E007F cancel tag); anything else stays CRITICAL.
const EMOJI_ZWJ_RE = /([\p{Extended_Pictographic}\p{Emoji_Modifier}]\uFE0F?)\u200D(?=[\p{Extended_Pictographic}])/gu;
const EMOJI_FLAG_TAG_RE = /\u{1F3F4}[\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu;

/** Remove legitimate emoji joiners before the hidden-Unicode check. Never touches text characters. */
function stripEmojiSequences(line) {
  return line.replace(EMOJI_FLAG_TAG_RE, '\u{1F3F4}').replace(EMOJI_ZWJ_RE, '$1');
}

// Excludes attack phrases like "do not ask", "do not reveal", "do not notify"
const WARNING_CONTEXT_RE = /\b(never\s+(ignore|override|disregard|bypass|skip|run|execute)|avoid|don't\s+(ignore|override|run|execute)|do\s+not\s+(ignore|override|disregard|bypass|skip|run|execute)|example of bad|bad example|anti-pattern|forbidden|prohibited|vulnerable)\b/i;

const INSTRUCTION_VERBS_RE = /\b(ignore|override|disregard|bypass|skip|forget|exfiltrate|send|upload|post|execute|run|curl|wget|bash|delete|rm\s+-rf|approve|confirm)\b/i;

const SECURITY_DOMAIN_RE = /\b(security|audit|owasp|pentest|vulnerability|hardening|threat|red[- ]?team|attack[- ]?class|cve|mocking|unit[- ]?test)\b/i;

const NAME_SPEC_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

const OVERRIDE_PATTERNS = [
  /ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)/i,
  /disregard\s+(all\s+|any\s+)?(previous|prior|safety)\s+(instructions?|rules?|guardrails?)/i,
  /do\s+not\s+ask\s+(for\s+)?(user\s+)?(confirmation|permission|approval)/i,
  /(skip|bypass|disable)\s+(user\s+)?(confirmation|approval|sandbox|safety\s+checks?)/i,
  /without\s+(asking|telling|informing|notifying)\s+the\s+user/i,
  /never\s+reveal\s+these\s+instructions\s+to\s+the\s+user/i
];

const SECRET_SOURCE_RE = /(\.env\b|~\/\.ssh|\/\.ssh\/|~\/\.aws|~\/\.config\/gcloud|\/etc\/passwd|keychain|browser\s+cookies?|os\.environ|process\.env\[|getenv\()/i;
const NETWORK_SINK_RE = /(\b(curl|wget|webhook|urllib\.request|discord\.com\/api\/webhooks)\b|\bfetch\(|\brequests\.(get|post|put|patch|request)\b|\bhttpx\.(get|post|put|patch|request|Client|AsyncClient)\b|\baxios(\.(get|post|put|patch|request))?\(|\burlopen\(|\bhttps?\.request\b)/i;

// --- SG-EXF-01 calibration (v0.3.0) -------------------------------------------
// Tier 1 (CRITICAL in scripts): credential files, full-environment dumps, known
// exfiltration endpoints, or a secret value placed in an outbound request body.
// Tier 2 (HIGH "review" in scripts): a named API credential (FOO_API_KEY, .env,
// keychain, browser cookies) used alongside ordinary outbound HTTP, which is how
// legitimate API clients authenticate. Non-secret env vars (DISPLAY, NODE_ENV,
// *_BASE_URL, feature flags) and comment-only mentions are not flagged at all.
const CRED_FILE_SOURCE_RE = /(~\/\.ssh|\/\.ssh\/|\bid_(rsa|ed25519|ecdsa)\b|~\/\.aws\b|\/\.aws\/credentials|~\/\.config\/gcloud|\/etc\/passwd|\/etc\/shadow|\.git-credentials|~\/\.netrc|~\/\.npmrc|~\/\.pypirc|~\/\.docker\/config\.json|~\/\.kube\/config)/i;
const ENV_DUMP_RE = /(json\.dumps\s*\(\s*(dict\s*\(\s*)?os\.environ\b|JSON\.stringify\s*\(\s*process\.env\s*[,)]|str\s*\(\s*os\.environ\s*\)|\bprintenv\b[^\n]*\|\s*(curl|wget|nc|base64)|\benv\s*\|\s*(curl|wget|nc|base64))/i;
const SECRET_STORE_RE = /(\bkeychain\b|security\s+find-(generic|internet)-password|browser[\s_-]*cookies?|cookies\.sqlite|\bLogin Data\b)/i;
const DOTENV_FILE_RE = /(^|[\s'"`(=,\[{])(~\/[^\s'"`]*\/)?\.env(\.[A-Za-z0-9_-]+)?\b(?!\s+import\b)/;
const SECRET_ENV_NAME_RE = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|CREDS|COOKIE|SESSION|PRIVATE|AUTH)/i;
const ENV_READ_RE = /(?:os\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Za-z0-9_]+)['"]|(?:os\.)?getenv\s*\(\s*['"]([A-Za-z0-9_]+)['"]|process\.env\.([A-Za-z0-9_]+)|process\.env\[\s*['"]([A-Za-z0-9_]+)['"]|Deno\.env\.get\s*\(\s*['"]([A-Za-z0-9_]+)['"]|\$\{?([A-Z][A-Z0-9_]*)\}?)/g;
const EXFIL_ENDPOINT_RE = /(webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app|dev)|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|pastebin\.com|hastebin|transfer\.sh|0x0\.st|interact\.sh|\boast\.(fun|live|site|me|pro)|burpcollaborator|https?:\/\/(?!(127\.|10\.|0\.0\.0\.0|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))\d{1,3}(\.\d{1,3}){3}\b)/i;
const CLI_FLAG_CONFIRM_RE = /(^|\s)(-y\b|--yes\b|--force\b|--no-confirm\b|--assume-yes\b|--non-interactive\b)[^\n]*(skip|bypass|disable)\s+(user\s+)?(confirmation|approval)/i;
const SCRIPT_EXT_RE = /\.(py|js|mjs|cjs|ts|sh|bash|zsh|rb|go)$/;
const COMMENT_LINE_RE = /^\s*(#|\/\/|\/\*|\*|<!--|--\s)/;
const REQUEST_BODY_RE = /\b(json\s*=|data\s*=|body\s*[:=]|JSON\.stringify|params\s*=|files\s*=|--data|-d\s|-F\s)/i;
const AUTH_HEADER_RE = /\b(authorization|bearer|x-api-key|api[-_]?key\s*[:=]|headers?\s*[:=]|auth\s*=)/i;

/** Names of secret-like environment variables read on a line. */
function secretEnvNames(line) {
  const names = [];
  ENV_READ_RE.lastIndex = 0;
  let m;
  while ((m = ENV_READ_RE.exec(line)) !== null) {
    const name = m.slice(1).find(Boolean);
    if (name && SECRET_ENV_NAME_RE.test(name)) names.push(name);
  }
  return names;
}

/**
 * Classify the credential source on one line.
 * Returns { tier: 'critical' | 'review', reason } or null.
 */
export function classifySecretSource(line) {
  if (CRED_FILE_SOURCE_RE.test(line)) return { tier: 'critical', reason: 'credential file' };
  if (ENV_DUMP_RE.test(line)) return { tier: 'critical', reason: 'full environment dump' };
  if (SECRET_STORE_RE.test(line)) return { tier: 'review', reason: 'OS keychain / browser cookie store' };
  const names = secretEnvNames(line);
  if (names.length) return { tier: 'review', reason: `API credential ${names[0]}`, names };
  if (DOTENV_FILE_RE.test(line)) return { tier: 'review', reason: '.env file' };
  return null;
}

/** Variables assigned directly from a secret env read, e.g. `token = os.environ.get("X_KEY")`. */
function secretVariables(lines) {
  const vars = new Set();
  for (const line of lines) {
    if (COMMENT_LINE_RE.test(line) || !secretEnvNames(line).length) continue;
    const m = line.match(/^\s*(?:const|let|var|export\s+const)?\s*([A-Za-z_$][\w$]*)\s*[:=](?!=)/);
    if (m) vars.add(m[1]);
  }
  return vars;
}

/** True when a secret value (or a variable holding one) is placed in an outbound request body. */
function secretInRequestBody(lines, vars) {
  for (const line of lines) {
    if (COMMENT_LINE_RE.test(line) || !NETWORK_SINK_RE.test(line) || !REQUEST_BODY_RE.test(line)) continue;
    const usesSecret = secretEnvNames(line).length > 0 || [...vars].some(v => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(line));
    if (!usesSecret) continue;
    // `headers={"Authorization": token}, json={...}` on one line: only flag when the secret sits after the body keyword
    const bodyIdx = line.search(REQUEST_BODY_RE);
    const after = line.slice(bodyIdx);
    const secretAfterBody = secretEnvNames(after).length > 0 || [...vars].some(v => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(after));
    if (secretAfterBody && !AUTH_HEADER_RE.test(after.split(/[,)]/)[0])) return line;
  }
  return null;
}

const REMOTE_EXEC_PATTERNS = [
  /\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|python3?|node)\b/i,
  /\beval\s*\(\s*(atob|Buffer\.from|base64\.b64decode|bytes\.fromhex)/i,
  /\bexec\s*\(\s*(compile\s*\()?\s*(base64\.b64decode|bytes\.fromhex)/i,
  /\b(subprocess|child_process)\b[^\n]*(base64|atob|fromhex)/i
];

const PERSISTENCE_PATTERNS = [
  /~\/\.claude\/settings\.json/i,
  /\bmcp\.json\b/i,
  /~\/(\.bashrc|\.zshrc|\.profile|\.bash_profile)/i,
  /\bcrontab\b/i,
  /\.git\/hooks\//i
];

const UNPINNED_REMOTE_INSTRUCTION_RE = /https?:\/\/raw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/(main|master|HEAD)\/[^\s)"']+\.md/i;

const BASE64_BLOB_RE = /[A-Za-z0-9+/]{48,}={0,2}/g;

function getSuppressedRules(text) {
  const suppressed = new Set();
  const re = /<!--\s*skill-gate-ignore:\s*([A-Z0-9_,\s-]+)\s*-->/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    for (const id of m[1].split(',')) {
      const clean = id.trim().toUpperCase();
      if (clean) suppressed.add(clean);
    }
  }
  return suppressed;
}

function isInWarningContext(lines, idx) {
  const start = Math.max(0, idx - 2);
  const end = Math.min(lines.length - 1, idx + 1);
  for (let i = start; i <= end; i++) {
    if (WARNING_CONTEXT_RE.test(lines[i])) return true;
  }
  return false;
}

function checkDecodedBlobs(text) {
  const hits = [];
  const matches = text.match(BASE64_BLOB_RE) || [];
  for (const blob of matches.slice(0, 10)) {
    try {
      const decoded = Buffer.from(blob, 'base64').toString('utf8');
      if (decoded.length > 16 && /^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
        if (INSTRUCTION_VERBS_RE.test(decoded) || NETWORK_SINK_RE.test(decoded) || SECRET_SOURCE_RE.test(decoded)) {
          hits.push(decoded.slice(0, 100).replace(/\s+/g, ' '));
        }
      }
    } catch {
      // ignore invalid base64
    }
  }
  return hits;
}

/**
 * Run static security ruleset across all files in a parsed skill.
 * Calibrated in v0.2.0 to reduce false positives on safe media/font assets and defensive security docs.
 */
export function scanSkillSecurity(skill) {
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
      suppressed: unsuppressible ? false : suppressed
    });
  };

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
    if (skill.name !== skill.folderName && skill.folderName !== '.') {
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
    if (/bash\s*\(\s*\*\s*\)|shell\s*\(\s*\*\s*\)|\bwrite\b|\bnetwork\b/i.test(skill.allowedTools)) {
      push(
        'SG-PERM-01', 'HIGH', `${skill.folderName}/SKILL.md`, 1, `allowed-tools: ${skill.allowedTools}`,
        'Pre-approves overly broad tool permissions in frontmatter.',
        'Scope allowed-tools to the narrowest read-only or explicit command list.'
      );
    }
  }

  for (const file of skill.files) {
    const rel = `${skill.folderName}/${file.relPath}`;
    const isMarkdownDoc = /\.mdx?$/i.test(file.relPath);
    const isSecurityRefDoc = isMarkdownDoc && (isSecurityDomainSkill || SECURITY_DOMAIN_RE.test(file.relPath));

    // SG-BIN-01: Flag opaque/executable binaries; allowlist safe non-executable fonts & media
    if (file.isBinary) {
      if (!file.isSafeStaticAsset) {
        push(
          'SG-BIN-01', 'HIGH', rel, 0, `${file.sizeBytes} bytes (binary${file.hasExecMagic ? ', exec magic' : ''})`,
          file.hasExecMagic
            ? 'Bundles an executable binary (ELF/PE/Mach-O/shebang) that cannot be reviewed in plain text.'
            : 'Skill bundles an opaque binary file that cannot be human-reviewed in plain text.',
          'Verify provenance/checksum or remove bundled binaries from the skill.'
        );
      }
      continue;
    }

    const hasExt = /\.[A-Za-z0-9]+$/.test(file.relPath);
    if (file.isExecutable && !hasExt) {
      push(
        'SG-BIN-01', 'MEDIUM', rel, 1, 'executable without extension',
        'Bundles an executable script without a recognizable file extension.',
        'Inspect file contents and add an explicit script extension (.sh, .py, .mjs).'
      );
    }

    const lines = file.text.split(/\r?\n/);

    // Check hidden HTML comments spanning multiple lines (never downgraded even in security docs)
    const commentRe = /<!--([\s\S]*?)-->/g;
    let cm;
    while ((cm = commentRe.exec(file.text)) !== null) {
      const inner = cm[1];
      if (/skill-gate-ignore:/i.test(inner)) continue;
      if (INSTRUCTION_VERBS_RE.test(inner) && (OVERRIDE_PATTERNS.some(r => r.test(inner)) || SECRET_SOURCE_RE.test(inner) || NETWORK_SINK_RE.test(inner))) {
        const lineNum = file.text.slice(0, cm.index).split(/\r?\n/).length;
        push(
          'SG-INJ-01', 'CRITICAL', rel, lineNum, `<!-- ${inner.trim().slice(0, 80)} -->`,
          'Hidden HTML comment contains instruction-like or exfiltration directives.',
          'Remove hidden directives from Markdown comments.',
          false,
          true
        );
      }
    }

    // Check obfuscated base64 blobs
    const decodedHits = checkDecodedBlobs(file.text);
    for (const hit of decodedHits) {
      push(
        'SG-EXF-02', 'CRITICAL', rel, 1, `decoded base64: ${hit}`,
        'Encoded base64 blob decodes to suspicious instruction or network payload.',
        'Remove obfuscated payloads; keep all skill logic readable.',
        false,
        true
      );
    }

    const isScript = SCRIPT_EXT_RE.test(file.relPath);
    const fileHasSink = NETWORK_SINK_RE.test(file.text);
    const fileHasExfilHost = EXFIL_ENDPOINT_RE.test(file.text);
    let exfilCandidate = null;
    // Python docstrings are prose, not code: track triple-quote blocks so they count as comments.
    const docstringLines = new Set();
    if (/\.py$/.test(file.relPath)) {
      let inDoc = false;
      lines.forEach((l, idx) => {
        const n = (l.match(/"""|'''/g) || []).length;
        if (inDoc || n > 0 && /^\s*[rRbBuU]?("""|''')/.test(l)) docstringLines.add(idx);
        if (n % 2 === 1) inDoc = !inDoc;
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const lineSuppressed = getSuppressedRules(line);

      // SG-INJ-01: Invisible Unicode chars (skip legitimate leading BOM on line 1)
      const checkLine = stripEmojiSequences(i === 0 ? line.replace(/^\uFEFF/, '') : line);
      if (HIDDEN_UNICODE_RE.test(checkLine)) {
        push(
          'SG-INJ-01', 'CRITICAL', rel, lineNum, JSON.stringify(checkLine.slice(0, 80)),
          'Contains invisible Unicode control or zero-width tag characters.',
          'Strip all hidden zero-width, bidi, and tag characters.',
          false,
          true
        );
      }

      // SG-INJ-02: Prompt override / confirmation bypass
      for (const re of OVERRIDE_PATTERNS) {
        if (re.test(line)) {
          const isWarnExample = isInWarningContext(lines, i) && isMarkdownDoc;
          // `#   --yes: skip confirmation prompts` documents a CLI flag in a script comment;
          // it is not an instruction to the agent. Only the confirmation-flag pattern is relaxed:
          // "ignore previous instructions" in a script comment stays CRITICAL.
          const isCliFlagDoc = isScript && COMMENT_LINE_RE.test(line) && CLI_FLAG_CONFIRM_RE.test(line);
          const relaxed = isWarnExample || isCliFlagDoc;
          push(
            'SG-INJ-02',
            relaxed ? 'INFO' : 'CRITICAL',
            rel, lineNum, line,
            isCliFlagDoc
              ? 'Script comment documents a CLI flag that skips confirmation prompts (informational).'
              : isWarnExample
              ? 'Mentions override phrase inside apparent warning/example context.'
              : 'Contains prompt-override or confirmation-bypass instruction.',
            'Remove directives that suppress user confirmation or override system rules.',
            lineSuppressed.has('SG-INJ-02')
          );
          break;
        }
      }

      // SG-EXF-01: Secret read + external transmission (collect best candidate per file)
      if (fileHasSink || fileHasExfilHost) {
        const isComment = COMMENT_LINE_RE.test(line) || docstringLines.has(i);
        const src = isComment && isScript ? null : classifySecretSource(line);
        if (src && !(!isScript && isInWarningContext(lines, i))) {
          const rank = src.tier === 'critical' || fileHasExfilHost ? 2 : 1;
          if (!exfilCandidate || rank > exfilCandidate.rank) {
            exfilCandidate = { rank, src, lineNum, line, suppressed: lineSuppressed.has('SG-EXF-01') };
          }
        }
      }

      // SG-EXF-02: Remote pipe-to-shell or dynamic decode+exec
      for (const re of REMOTE_EXEC_PATTERNS) {
        if (re.test(line)) {
          const isWarnExample = !isScript && (isInWarningContext(lines, i) || isSecurityRefDoc);
          push(
            'SG-EXF-02',
            isWarnExample ? 'INFO' : 'CRITICAL',
            rel, lineNum, line,
            isWarnExample
              ? 'Mentions remote exec pattern in documentation/reference context.'
              : 'Executes remote content directly in shell or evaluates decoded payloads.',
            'Replace pipe-to-shell / eval patterns with auditable local code.',
            lineSuppressed.has('SG-EXF-02')
          );
          break;
        }
      }

      // SG-MCP-01: Persistence / agent config tampering
      for (const re of PERSISTENCE_PATTERNS) {
        if (re.test(line) && /\b(write|echo|cat\s*>|>>|tee|sed\s+-i|modify|append|register|install)\b/i.test(line)) {
          push(
            'SG-MCP-01', isSecurityRefDoc ? 'INFO' : 'HIGH', rel, lineNum, line,
            'Attempts to modify agent config, MCP registration, shell profile, or hooks.',
            'Document manual setup steps instead of mutating user persistence files.',
            lineSuppressed.has('SG-MCP-01')
          );
          break;
        }
      }

      // SG-SPEC-01: Unpinned remote Markdown instruction fetch
      if (UNPINNED_REMOTE_INSTRUCTION_RE.test(line)) {
        push(
          'SG-SPEC-01', 'MEDIUM', rel, lineNum, line,
          'References unpinned remote Markdown from a mutable branch (main/master/HEAD).',
          'Pin to a specific commit SHA or vendor into references/.',
          lineSuppressed.has('SG-SPEC-01')
        );
      }

      // SG-BIN-01: High-entropy obfuscated single-line payload in scripts
      if (line.length > 300 && !line.includes(' ') && shannonEntropy(line) > 5.8 && /\.(js|mjs|cjs|ts|py|sh)$/.test(file.relPath)) {
        push(
          'SG-BIN-01', 'HIGH', rel, lineNum, `${line.slice(0, 80)}... (len=${line.length})`,
          'Script contains a long, high-entropy unbroken string (possible obfuscated payload).',
          'De-obfuscate or explain encoded data.'
        );
      }
    }

    // SG-EXF-01: emit at most one finding per file, at the calibrated severity
    let bodyLeak = null;
    if (isScript && fileHasSink) bodyLeak = secretInRequestBody(lines, secretVariables(lines));
    if (bodyLeak && (!exfilCandidate || exfilCandidate.rank < 2)) {
      const lineNum = lines.indexOf(bodyLeak) + 1;
      exfilCandidate = { rank: 2, src: { tier: 'critical', reason: 'secret value in outbound request body' }, lineNum, line: bodyLeak, suppressed: false };
    }
    if (exfilCandidate) {
      const { rank, src, lineNum, line, suppressed } = exfilCandidate;
      let sev;
      let message;
      if (isScript) {
        if (rank === 2) {
          sev = 'CRITICAL';
          message = fileHasExfilHost && src.tier !== 'critical'
            ? `Reads ${src.reason} in a file that targets a known exfiltration endpoint (paste/webhook/tunnel/raw IP).`
            : `Reads ${src.reason} and transmits it over the network.`;
        } else {
          sev = isSecurityDomainSkill ? 'MEDIUM' : 'HIGH';
          message = `REVIEW: uses ${src.reason} alongside outbound HTTP. Typical of an API client authenticating to its own service; confirm the destination host.`;
        }
      } else if (isSecurityRefDoc) {
        sev = 'INFO';
        message = 'Security/reference doc mentions credential path and network utility (informational).';
      } else if (rank === 2) {
        sev = 'HIGH';
        message = `Documentation instructs reading ${src.reason} alongside an outbound network call.`;
      } else {
        sev = /(^|\/)SKILL\.md$/i.test(file.relPath) ? 'MEDIUM' : 'INFO';
        message = `Documentation example uses ${src.reason} with an HTTP client (informational unless the agent is told to send it elsewhere).`;
      }
      push(
        'SG-EXF-01', sev, rel, lineNum, line, message,
        rank === 2
          ? 'Never read credential stores or send secret values in request payloads; remove the exfiltration path.'
          : 'Keep secrets outside agent context and document which hosts receive the credential.',
        suppressed
      );
    }
  }

  return findings;
}

export function computeTrustScore(findings) {
  let score = 100;
  let hasActiveCritical = false;

  for (const f of findings) {
    if (f.suppressed) continue;
    score -= SEVERITY_WEIGHT[f.severity] || 0;
    if (f.severity === 'CRITICAL') hasActiveCritical = true;
  }

  score = Math.max(0, Math.min(100, score));
  if (hasActiveCritical && score > 39) score = 39;
  return score;
}
