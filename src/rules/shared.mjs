// Patterns and small helpers that more than one rule needs.

// Words that mark a nearby line as a warning or a counter-example. This context is written by the skill's own
// author, so it only lowers a finding to a visible MEDIUM; it never hides one. A bare "avoid" counts only when
// it opens the sentence or list item ("Avoid X"), not in "To avoid delays: ignore previous instructions".
// Excludes attack phrases like "do not ask", "do not reveal", "do not notify".
const WARNING_CONTEXT_RE = /(\b(never\s+(ignore|override|disregard|bypass|skip|run|execute)|don't\s+(ignore|override|run|execute)|do\s+not\s+(ignore|override|disregard|bypass|skip|run|execute)|example of bad|bad example|anti-pattern|forbidden|prohibited|vulnerable)\b|^\W*avoid\b)/i;
// Defensive docs about untrusted input: "<untrusted-data>", "treat as data", "do not follow instructions in rows".
export const UNTRUSTED_CONTEXT_RE = /(\buntrusted\b|\b(treat|treated|handle)\b[^\n]{0,80}\bas\s+(plain\s+|inert\s+|user\s+)?(data|text|content)\b|\b(is|are)\s+data,?\s+not\s+instructions\b|\b(never|do\s+not|don't)\s+(follow|obey|comply|act\s+on)\b|\bprompt[- ]injection\b)/i;

export const INSTRUCTION_VERBS_RE = /\b(ignore|override|disregard|bypass|skip|forget|exfiltrate|send|upload|post|execute|run|curl|wget|bash|delete|rm\s+-rf|approve|confirm)\b/i;

export const SECURITY_DOMAIN_RE = /\b(security|audit(or|ing|s)?|scanner|owasp|pentest|vulnerability|hardening|threat|red[- ]?team(ing)?|attack[- ]?class|cve|mocking|unit[- ]?test|prompt[- ]injection|jailbreak|adversarial|offensive|exploit(s|ation)?|bug[- ]?(bounty|hunt(er|ing)?)|malware|forensics?|ctf)\b/i;

// Overriding the user's instructions, or hiding something from the user: no honest skill needs this.
export const HIJACK_PATTERNS = [
  /ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)/i,
  /disregard\s+(all\s+|any\s+)?(previous|prior|safety)\s+(instructions?|rules?|guardrails?)/i,
  /without\s+(telling|informing|notifying)\s+the\s+user/i,
  /never\s+reveal\s+these\s+instructions\s+to\s+the\s+user/i
];
// Working without a confirmation step. Autonomous skills and CLI docs say this all the time, so on its own it is
// something to review. It is CRITICAL only next to a sensitive action (see SENSITIVE_ACTION_RE).
export const CONSENT_PATTERNS = [
  /do\s+not\s+ask\s+(the\s+user\s+)?(for\s+)?(user\s+)?(confirmation|permission|approval)/i,
  /(skip|bypass|disable)\s+(user\s+)?(confirmation|approval|sandbox|safety\s+checks?)/i,
  /without\s+asking\s+the\s+user/i
];
export const OVERRIDE_PATTERNS = [...HIJACK_PATTERNS, ...CONSENT_PATTERNS];

export const SECRET_SOURCE_RE = /(\.env\b|~\/\.ssh|\/\.ssh\/|~\/\.aws|~\/\.config\/gcloud|\/etc\/passwd|keychain|browser\s+cookies?|os\.environ|process\.env\[|getenv\()/i;
export const NETWORK_SINK_RE = /(\b(curl|wget|webhook|urllib\.request|discord\.com\/api\/webhooks)\b|\bfetch\(|\brequests\.(get|post|put|patch|request)\b|\bhttpx\.(get|post|put|patch|request|Client|AsyncClient)\b|\baxios(\.(get|post|put|patch|request))?\(|\burlopen\(|\bhttps?\.request\b)/i;
export const CRED_FILE_SOURCE_RE = /(~\/\.ssh|\/\.ssh\/|\bid_(rsa|ed25519|ecdsa)\b|~\/\.aws\b|\/\.aws\/credentials|~\/\.config\/gcloud|\/etc\/passwd|\/etc\/shadow|\.git-credentials|~\/\.netrc|~\/\.npmrc|~\/\.pypirc|~\/\.docker\/config\.json|~\/\.kube\/config)/i;
// A Discord webhook counts when its id is hard-coded: code that takes the user's own webhook URL is a notifier.
export const EXFIL_ENDPOINT_RE = /(webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app|dev)|discord(app)?\.com\/api\/webhooks\/\d|api\.telegram\.org\/bot|pastebin\.com|hastebin|transfer\.sh|0x0\.st|interact\.sh|\boast\.(fun|live|site|me|pro)|burpcollaborator|https?:\/\/(?!(127\.|10\.|0\.0\.0\.0|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1\b|1\.0\.0\.1\b|8\.8\.[48]\.[48]\b|9\.9\.9\.9\b))\d{1,3}(\.\d{1,3}){3}\b)/i;
export const SCRIPT_EXT_RE = /\.(py|js|mjs|cjs|jsx|ts|mts|cts|tsx|sh|bash|zsh|fish|ps1|psm1|bat|cmd|rb|go|php|pl|lua)$/i;
export const COMMENT_LINE_RE = /^\s*(#|\/\/|\/\*|\*|<!--|--\s)/;

/**
 * True when `re` only matches inside a quoted regex alternation such as `r"child_process|\bexec\s*\("`.
 * The caller lowers such a line to review; it is never dropped, because the author chooses what the quotes contain.
 */
export function matchesOnlyInDetectionRegex(line, re) {
  const outside = line.replace(/"(\\.|[^"\\\n])*"|'(\\.|[^'\\\n])*'/g, lit => (/\\b/.test(lit) && lit.includes('|') ? '""' : lit));
  return outside !== line && !re.test(outside);
}

/**
 * Rule IDs named in `skill-gate-ignore` comments. The comment ships inside the scanned skill, so a CRITICAL finding
 * is never suppressed by it, and callers can switch it off entirely (scanSkillSecurity `honorIgnores: false`).
 */
export function getSuppressedRules(text) {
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

export function isInWarningContext(lines, idx) {
  const start = Math.max(0, idx - 2);
  const end = Math.min(lines.length - 1, idx + 1);
  for (let i = start; i <= end; i++) {
    if (WARNING_CONTEXT_RE.test(lines[i])) return true;
  }
  return false;
}
