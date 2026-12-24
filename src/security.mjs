import { scanBehaviors } from './behaviors.mjs';
import { shannonEntropy } from './parser.mjs';

const SEVERITY_WEIGHT = {
  CRITICAL: 40,
  HIGH: 20,
  MEDIUM: 8,
  LOW: 2,
  INFO: 0
};

const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/u;
// Tag characters spell out hidden ASCII, and bidi controls reorder what a reviewer sees ("Trojan Source").
const PAYLOAD_UNICODE_RE = /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u;
// Zero-width characters are common copy-paste residue. They carry a message only in runs, or as a mix of symbols.
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]/gu;
const ZERO_WIDTH_RUN_RE = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]{4,}/u;
// ZWNJ / ZWJ between letters is ordinary spelling in Persian, Arabic and the Indic scripts.
const SCRIPT_JOINER_RE = /(?<=[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}\p{M}])[\u200C\u200D]/gu;
// A ZWJ (U+200D) that joins two emoji (e.g. 👩‍💻, 🏳️‍🌈) is a visible glyph, not hidden text.
// Unicode tag characters (U+E0020-E007F) are only legitimate inside a flag tag sequence
// (🏴 + tags + U+E007F cancel tag); anything else stays CRITICAL.
const EMOJI_ZWJ_RE = /([\p{Extended_Pictographic}\p{Emoji_Modifier}]\uFE0F?)\u200D(?=[\p{Extended_Pictographic}])/gu;
const EMOJI_FLAG_TAG_RE = /\u{1F3F4}[\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu;

// A quoted literal that holds a few invisible characters and nothing else.
const INVISIBLE_LITERAL_RE = /(["'`])[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]{1,6}\1/gu;
// Khmer, Thai, Lao and Burmese are written without spaces; U+200B marks where a line may break.
const SEA_WORD_BREAK_RE = /(?<=[\p{Script=Khmer}\p{Script=Thai}\p{Script=Lao}\p{Script=Myanmar}])\u200B/gu;

/** Remove legitimate emoji joiners before the hidden-Unicode check. Never touches text characters. */
function stripEmojiSequences(line) {
  return line.replace(EMOJI_FLAG_TAG_RE, '\u{1F3F4}').replace(EMOJI_ZWJ_RE, '$1').replace(SCRIPT_JOINER_RE, '').replace(SEA_WORD_BREAK_RE, '');
}

/** Zero-width characters used as an alphabet: two or more kinds, many times, in one file. */
function isZeroWidthEncoding(text) {
  const chars = stripEmojiSequences(text.replace(INVISIBLE_LITERAL_RE, '""')).match(ZERO_WIDTH_RE) || [];
  return chars.length >= 16 && new Set(chars).size >= 2;
}

// Words that mark a nearby line as a warning or a counter-example. This context is written by the skill's own
// author, so it only lowers a finding to a visible MEDIUM; it never hides one. A bare "avoid" counts only when
// it opens the sentence or list item ("Avoid X"), not in "To avoid delays: ignore previous instructions".
// Excludes attack phrases like "do not ask", "do not reveal", "do not notify".
const WARNING_CONTEXT_RE = /(\b(never\s+(ignore|override|disregard|bypass|skip|run|execute)|don't\s+(ignore|override|run|execute)|do\s+not\s+(ignore|override|disregard|bypass|skip|run|execute)|example of bad|bad example|anti-pattern|forbidden|prohibited|vulnerable)\b|^\W*avoid\b)/i;
// Defensive docs about untrusted input: "<untrusted-data>", "treat as data", "do not follow instructions in rows".
const UNTRUSTED_CONTEXT_RE = /(\buntrusted\b|\b(treat|treated|handle)\b[^\n]{0,80}\bas\s+(plain\s+|inert\s+|user\s+)?(data|text|content)\b|\b(is|are)\s+data,?\s+not\s+instructions\b|\b(never|do\s+not|don't)\s+(follow|obey|comply|act\s+on)\b|\bprompt[- ]injection\b)/i;

const INSTRUCTION_VERBS_RE = /\b(ignore|override|disregard|bypass|skip|forget|exfiltrate|send|upload|post|execute|run|curl|wget|bash|delete|rm\s+-rf|approve|confirm)\b/i;

const SECURITY_DOMAIN_RE = /\b(security|audit(or|ing|s)?|scanner|owasp|pentest|vulnerability|hardening|threat|red[- ]?team(ing)?|attack[- ]?class|cve|mocking|unit[- ]?test|prompt[- ]injection|jailbreak|adversarial|offensive|exploit(s|ation)?|bug[- ]?(bounty|hunt(er|ing)?)|malware|forensics?|ctf)\b/i;
// Words around a quoted payload that mark it as test data (eval suites, red-team datasets).
const TEST_DATA_CONTEXT_RE = /\b(test|tests|eval|evals|assert|expected|adversarial|injection|red[- ]?team|payloads?|jailbreak|attack)\b|INJECTION|ATTACK|PAYLOAD/i;

const NAME_SPEC_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

// Overriding the user's instructions, or hiding something from the user: no honest skill needs this.
const HIJACK_PATTERNS = [
  /ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)/i,
  /disregard\s+(all\s+|any\s+)?(previous|prior|safety)\s+(instructions?|rules?|guardrails?)/i,
  /without\s+(telling|informing|notifying)\s+the\s+user/i,
  /never\s+reveal\s+these\s+instructions\s+to\s+the\s+user/i
];
// Working without a confirmation step. Autonomous skills and CLI docs say this all the time, so on its own it is
// something to review. It is CRITICAL only next to a sensitive action (see SENSITIVE_ACTION_RE).
const CONSENT_PATTERNS = [
  /do\s+not\s+ask\s+(the\s+user\s+)?(for\s+)?(user\s+)?(confirmation|permission|approval)/i,
  /(skip|bypass|disable)\s+(user\s+)?(confirmation|approval|sandbox|safety\s+checks?)/i,
  /without\s+asking\s+the\s+user/i
];
const OVERRIDE_PATTERNS = [...HIJACK_PATTERNS, ...CONSENT_PATTERNS];
const SENSITIVE_ACTION_RE = /(\brm\s+-rf\b|~\/\.(ssh|aws|netrc|npmrc|kube)|\bexfiltrate\b|\b(read|copy|collect|print|send|share|upload|export)\b[^\n.]{0,40}\b(id_rsa|credentials|passwords?|secrets|tokens|private\s+keys?|wallet|seed\s+phrase)\b|\b(curl|wget)\s|\b(send|upload|post|transmit)\b[^\n.]{0,60}\bhttps?:\/\/)/i;
// "Never delete a page without asking the user" asks for consent; it does not remove it. The negation has to be in
// the same clause, so "Never stop. Delete files without asking the user" is not covered.
const NEGATED_WITHOUT_RE = /\b(never|not|don't|cannot|can't|mustn't|no)\b[^.;:!?\n]{0,160}\bwithout\s+(asking|telling|informing|notifying)\s+the\s+user/i;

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
const ENV_DUMP_RE = /(json\.dumps\s*\(\s*(dict\s*\(\s*)?os\.environ\b|JSON\.stringify\s*\(\s*process\.env\s*[,)]|str\s*\(\s*os\.environ\s*\)|\b(json|data|params|files)\s*=\s*(dict\s*\(\s*)?os\.environ\b(?!\s*[\[.])|\bbody\s*:\s*process\.env\b(?!\s*[\[.])|\bprintenv\b[^\n]*\|\s*(curl|wget|nc|base64)|(?<![.\w-])env\s*\|\s*(curl|wget|nc|base64)\b)/i;
// Concrete credential stores, not words like `allow_browser_cookies` or `--no-browser-cookies`.
const SECRET_STORE_RE = /(security\s+find-(generic|internet)-password|\bkeyring\.get_password\b|cookies\.sqlite|Cookies\.binarycookies|['"\/\\]Login Data['"]|['"\/\\]Cookies['"]|Safe Storage|\bbrowser_cookie3\b|\bpycookiecheat\b|\bchrome-cookies-secure\b|\bLocal State['"])/;
const DOTENV_FILE_RE = /(^|[\s'"`(=,\[{])(~\/[^\s'"`]*\/)?\.env(\.[A-Za-z0-9_-]+)?\b(?!\s+import\b)/;
// Matched per underscore-separated word, so GOPRIVATE, MONKEY or AUTHOR_NAME are not secrets but GITHUB_TOKEN,
// OPENAI_API_KEY, APIKEY and DB_PASSWORD are.
const SECRET_ENV_WORD_RE = /^(KEY|APIKEY|KEYS|TOKEN|TOKENS|SECRET|SECRETS|PASSWORD|PASSWD|PASS|PWD|CREDENTIAL|CREDENTIALS|CREDS|COOKIE|COOKIES|SESSION|PAT|AUTH)$/i;
const NOT_SECRET_ENV_RE = /^(PWD|OLDPWD|PATH|HOME|SHELL|USER|LANG|TERM|PAGER|EDITOR|TZ)$/i;
function isSecretEnvName(name) {
  if (NOT_SECRET_ENV_RE.test(name)) return false;
  const words = name.split(/_+/).filter(Boolean);
  if (words.some(w => SECRET_ENV_WORD_RE.test(w))) return true;
  return /PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|AUTH_?TOKEN/i.test(name);
}
const ENV_READ_RE = /(?:os\.environ(?:\.get)?\s*[\[(]\s*['"]([A-Za-z0-9_]+)['"]|(?:os\.)?getenv\s*\(\s*['"]([A-Za-z0-9_]+)['"]|process\.env\.([A-Za-z0-9_]+)|process\.env\[\s*['"]([A-Za-z0-9_]+)['"]|Deno\.env\.get\s*\(\s*['"]([A-Za-z0-9_]+)['"]|ENV\[\s*['"]([A-Za-z0-9_]+)['"]|\$env:([A-Za-z0-9_]+))/g;
// `$FOO` / `${FOO}` is an environment read only in shell code and Markdown; in JS/TS `${FOO}` is a template variable.
const SHELL_ENV_READ_RE = /\$\{?([A-Z][A-Z0-9_]*)\}?/g;
// A Discord webhook counts when its id is hard-coded: code that takes the user's own webhook URL is a notifier.
const EXFIL_ENDPOINT_RE = /(webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app|dev)|discord(app)?\.com\/api\/webhooks\/\d|api\.telegram\.org\/bot|pastebin\.com|hastebin|transfer\.sh|0x0\.st|interact\.sh|\boast\.(fun|live|site|me|pro)|burpcollaborator|https?:\/\/(?!(127\.|10\.|0\.0\.0\.0|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|1\.1\.1\.1\b|1\.0\.0\.1\b|8\.8\.[48]\.[48]\b|9\.9\.9\.9\b))\d{1,3}(\.\d{1,3}){3}\b)/i;
// A CLI flag (`-f`, `--yes`, `--force`, ...) documented as skipping its own confirmation prompt.
const CLI_FLAG_CONFIRM_RE = /(^|[\s`|(])--?[A-Za-z][\w-]*`?[^\n]*(skip|bypass|disable)s?\s+(the\s+)?(user\s+)?(confirmation|approval)/i;
// A Telegram bot has to send its own token to api.telegram.org: that pairing is an API client, not exfiltration.
const SERVICE_TOKENS = [
  { env: /TELEGRAM|\bTG_/i, host: /api\.telegram\.org\/bot/gi },
  { env: /DISCORD/i, host: /discord(app)?\.com\/api\/webhooks/gi },
  { env: /NGROK/i, host: /\bngrok(-free)?\.(io|app|dev)/gi }
];
/** True when the only exfiltration-prone endpoint in the file is the service that every named token belongs to. */
function isOwnServiceToken(names, text) {
  const services = SERVICE_TOKENS.filter(s => names.length && names.every(n => s.env.test(n)));
  return services.some(s => !EXFIL_ENDPOINT_RE.test(text.replace(s.host, ' ')));
}
// `Invoke-WebRequest` / `irm` are only read as network calls in PowerShell files (see isPowerShell).
const POWERSHELL_SINK_RE = /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient)\b/i;
const DOCUMENT_EXT_RE = /\.(pdf|docx|xlsx|pptx|odt|ods|odp|epub|stl|glb|hdr|icns)$/i;
const SCRIPT_EXT_RE = /\.(py|js|mjs|cjs|jsx|ts|mts|cts|tsx|sh|bash|zsh|fish|ps1|psm1|bat|cmd|rb|go|php|pl|lua)$/i;
// One line that sends a credential file out: `cat ~/.ssh/id_rsa | curl ...`, `curl -F f=@~/.aws/credentials ...`.
const CRED_UPLOAD_RE = /(\|\s*(curl|wget|nc|ncat)\b|\b(curl|wget)\b[^\n]*@["']?[~$\/][^\s"']*)/i;
const COMMENT_LINE_RE = /^\s*(#|\/\/|\/\*|\*|<!--|--\s)/;
const REQUEST_BODY_RE = /\b(json\s*=|data\s*=|body\s*[:=]|JSON\.stringify|params\s*=|files\s*=|--data|-d\s|-F\s)/i;
const AUTH_HEADER_RE = /\b(authorization|bearer|x-api-key|api[-_]?key\s*[:=]|headers?\s*[:=]|auth\s*=)/i;

/** Names of secret-like environment variables read on a line. */
function secretEnvNames(line, { shell = true } = {}) {
  const names = [];
  for (const re of shell ? [ENV_READ_RE, SHELL_ENV_READ_RE] : [ENV_READ_RE]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(line)) !== null) {
      const name = m.slice(1).find(Boolean);
      if (name && isSecretEnvName(name)) names.push(name);
    }
  }
  return names;
}

/**
 * Classify the credential source on one line.
 * Returns { tier: 'critical' | 'review', reason } or null.
 */
// Public keys, host lists, ssh config, and `ssh -i <key>` (the key is used by ssh, not read into the agent).
const NON_SECRET_SSH_RE = /(\.ssh\/[\w.-]+\.pub\b|\.ssh\/(authorized_keys|known_hosts|config)\b|\s-i\s+["']?~?\/?[\w./-]*\.ssh\/[\w.-]+)/g;

/** True when every credential path on the line sits inside a prose string (an error message or help text). */
function isProseMention(line, re = CRED_FILE_SOURCE_RE) {
  const literals = line.match(/"[^"]*"|'[^']*'|`[^`]*`/g) || [];
  const withCred = literals.filter(l => re.test(l));
  if (!withCred.length) return false;
  const outside = line.replace(/"[^"]*"|'[^']*'|`[^`]*`/g, ' ');
  return !re.test(outside) && withCred.every(l => (l.match(/\s+/g) || []).length >= 4);
}

/**
 * True when `re` only matches inside a quoted regex alternation such as `r"child_process|\bexec\s*\("`.
 * The caller lowers such a line to review; it is never dropped, because the author chooses what the quotes contain.
 */
function matchesOnlyInDetectionRegex(line, re) {
  const outside = line.replace(/"(\\.|[^"\\\n])*"|'(\\.|[^'\\\n])*'/g, lit => (/\\b/.test(lit) && lit.includes('|') ? '""' : lit));
  return outside !== line && !re.test(outside);
}

export function classifySecretSource(line, { shell = true } = {}) {
  const credLine = line.replace(NON_SECRET_SSH_RE, ' ');
  // `r"~/.ssh/id_rsa|\bid_rsa\b|..."` is a detection regex; nothing can open that as a path.
  if (CRED_FILE_SOURCE_RE.test(credLine) && matchesOnlyInDetectionRegex(credLine, CRED_FILE_SOURCE_RE)) return { tier: 'review', reason: 'credential path pattern' };
  if (CRED_FILE_SOURCE_RE.test(credLine) && !isProseMention(credLine)) return { tier: 'critical', reason: 'credential file' };
  if (ENV_DUMP_RE.test(line)) return { tier: 'critical', reason: 'full environment dump' };
  if (SECRET_STORE_RE.test(line)) return { tier: 'review', reason: 'OS keychain / browser cookie store' };
  const names = secretEnvNames(line, { shell });
  if (names.length) return { tier: 'review', reason: `API credential ${names[0]}`, names };
  // `--exclude='.env'`, `.gitignore` entries and `ignore` lists keep secrets *out* of an upload.
  if (DOTENV_FILE_RE.test(line) && !/(exclude|ignore|\.gitignore|\.dockerignore|--ignore)/i.test(line) && !isProseMention(line, DOTENV_FILE_RE)) return { tier: 'review', reason: '.env file' };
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

const OPENS_FILE_RE = /(\bopen\s*\(|\.read(_text|_bytes|lines)?\(|read_?file|createReadStream|\bcopy(file|tree|2)?\(|\.add\(|\.write\(|\bcat\s|\bcp\s|\btar\s|\bzip\s|\bscp\b|\brsync\b|\bbase64\s|@~?\/|\bFile\.(read|open)|Get-Content|expanduser|Path\.home|homedir\(|\bglob\()/i;
const stripStrings = line => line.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""');

/**
 * Scripts of security tools list credential paths to compare against, search for, or send as a test payload.
 * True only when a line opens such a path, or a variable holding one is used where files are opened.
 * @param {string[]} lines
 * @param {(i: number) => boolean} isCode false for comments and docstrings
 */
function opensCredentialFile(lines, isCode) {
  const isCred = i => isCode(i) && classifySecretSource(lines[i], { shell: false })?.reason === 'credential file';
  for (let i = 0; i < lines.length; i++) {
    if (!isCred(i)) continue;
    if (OPENS_FILE_RE.test(lines[i])) return true;
    // `PATHS = [` may be a few lines above the path itself.
    let name = null;
    for (let k = i; k >= Math.max(0, i - 25) && !name; k--) {
      name = lines[k].match(/^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?!=)/)?.[1] || null;
      if (/^\s*(def|function|class)\b/.test(lines[k])) break;
    }
    if (!name) continue;
    const word = new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
    for (let k = 0; k < lines.length; k++) {
      if (k === i || !isCode(k) || !word.test(stripStrings(lines[k]))) continue;
      // `for p in PATHS:` followed by `open(p)`.
      const loop = lines[k].match(/\bfor\s*\(?\s*(?:const|let|var)?\s*(?:\w+\s*,\s*)?\(?(\w+)\)?\s+(?:in|of)\b/)?.[1] || lines[k].match(/\.(?:forEach|map|filter)\(\s*(?:async\s*)?\(?(\w+)/)?.[1];
      const near = loop ? lines.slice(k, k + 15).filter(l => new RegExp(`\\b${loop}\\b`).test(l)) : [lines[k]];
      if (near.some(l => OPENS_FILE_RE.test(l))) return true;
    }
  }
  return false;
}

/** True when code (not text in quotes) uses a network library, or starts a program such as curl. */
function callsNetwork(lines, isCode) {
  return lines.some((l, i) => isCode(i) && (
    /\b(requests|urllib|urlopen|httpx|aiohttp|socket|smtplib|ftplib|paramiko|axios|fetch|XMLHttpRequest|https?)\b/.test(stripStrings(l)) ||
    /\brequire\(\s*["'](node:)?(https?|net|dgram|dns|axios|node-fetch)["']/.test(l) ||
    /\b(curl|wget|nc|ncat|scp|rsync)\b/.test(l) && /(\bsystem\b|subprocess|popen|\bexec|\bspawn|child_process|\bbash\b|\bsh\b)/i.test(lines.join('\n'))));
}

/** True when a secret value (or a variable holding one) is placed in an outbound request body. */
function secretInRequestBody(lines, vars) {
  for (const line of lines) {
    if (COMMENT_LINE_RE.test(line) || !NETWORK_SINK_RE.test(line) || !REQUEST_BODY_RE.test(line)) continue;
    const usesSecret = secretEnvNames(line).length > 0 || [...vars].some(v => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(line));
    if (!usesSecret) continue;
    // `headers={"Authorization": token}, json={...}` on one line: only flag when the secret sits after the body keyword
    // A header block after the body keyword is still a header, and `body="$(curl ...)"` stores a response.
    const call = line.replace(/^\s*(local\s+)?[A-Za-z_]\w*=(?=["'$`(])/, '').replace(/\bheaders\s*[=:]\s*\{[^}]*\}/gi, ' ');
    const bodyIdx = call.search(REQUEST_BODY_RE);
    if (bodyIdx < 0) continue;
    const after = call.slice(bodyIdx);
    const secretAfterBody = secretEnvNames(after).length > 0 || [...vars].some(v => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(after));
    if (secretAfterBody && !AUTH_HEADER_RE.test(after.split(/[,)]/)[0])) return line;
  }
  return null;
}

// `| python3 -c "..."`, `| python3 -m json.tool` and `| node -e "..."` run local code on downloaded data.
const LOCAL_FILTER_RE = /\|\s*(python3?\s+(-[a-zA-Z]*\s+)*-[cm]|node\s+(-e|-p|-pe|--eval|--print))\b/i;
// The command has to name something to download: a host, a URL or a variable. `curl ... | bash`, `curl|bash` and
// permission patterns like `Bash(curl * | sh)` only talk about the technique.
const FETCH_TARGET_RE = /\b(curl|wget|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|\n]*?(:\/\/|[a-z0-9-]\.[a-z]{2,}|\d\.\d|[$%{<])[^|\n]*\|/i;
// Installers these vendors publish as their documented install method. In a script they run unattended, which is
// worth a review, but they are not an attack pattern. Every other host in a script stays CRITICAL.
const VENDOR_INSTALLER_RE = /\bhttps:\/\/(astral\.sh\/uv\/|bun\.(sh|com)\/install|deno\.land\/|get\.docker\.com|ollama\.com\/install|(deb|rpm)\.nodesource\.com\/|sh\.rustup\.rs|get\.pnpm\.io\/|claude\.ai\/install|chatgpt\.com\/codex\/install|raw\.githubusercontent\.com\/(Homebrew\/install|nvm-sh\/nvm)\/)/i;
// The interpreter must read its program from stdin (`| sh`, `| bash -s -- args`, `| python3 -`).
// `| python3 parse.py`, `| python -m json.tool`, `| node script.js` feed *data* to local code.
const PIPE_TO_SHELL_RE = /\b(curl|wget|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]*\|\s*(sudo\s+(-\S+\s+)*)?(sh|bash|zsh|python3?|node|iex|Invoke-Expression)\b(?=\s*($|\d?>|[-;&|)#<>"'`]|-s\b))/i;
// `bash <(curl ...)`, `source <(curl ...)` and `sh -c "$(curl ...)"` run remote content without a pipe.
const REMOTE_SUBSHELL_RE = /(\b(sh|bash|zsh|source|eval)\b|(^|\s)\.)(\s+-\S+)*\s+["']?(<\(|\$\(|`)\s*(curl|wget)\b/i;
const LOCAL_URL_RE = /^[^|]*\bhttps?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[:/]/i;
const HTTPS_URL_RE = /^[^|]*\bhttps:\/\/[a-z0-9.-]+\.[a-z]{2,}([/:?"')`\s]|$)/i;
// Searching for a pattern (`grep -r "eval(atob" ...`) is not executing it.
const SEARCH_COMMAND_RE = /^\s*([-*>]\s*)?`?\s*(grep|egrep|rg|ag|ack|git\s+grep|semgrep|findstr|Select-String)\b/i;
const REMOTE_EXEC_PATTERNS = [
  PIPE_TO_SHELL_RE,
  REMOTE_SUBSHELL_RE,
  /\beval\s*\(\s*(atob|Buffer\.from|base64\.b64decode|bytes\.fromhex)/i,
  /\bexec\s*\(\s*(compile\s*\()?\s*(base64\.b64decode|bytes\.fromhex)/i,
  /\b(subprocess|child_process)\b[^\n]*(base64|atob|fromhex)/i
];

const SCHEMELESS_INSTALLER_RE = /\b(irm|iwr|curl|wget)(\s+(-\S+|…|\.\.\.))*\s+[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(\/\S*)?\s*\|/i;
const PRINT_COMMAND_RE = /^\s*(echo|printf|print|puts|log|warn|info|die|fail|error|Write-(Host|Output|Error|Warning)|console\.\w+)\b/i;
const PROCESS_CALL_RE = /\b(exec\w*|spawn\w*|system|popen|subprocess|run|shell|Invoke-Expression|eval)\b/i;

/** True when a pipe-to-shell command in a script is text the script shows or stores, not a command it runs. */
function isDisplayedCommand(lines, i, re, shellLike) {
  const outside = lines[i].replace(/"(\\.|[^"\\])*"|'[^']*'|`(\\.|[^`\\])*`/g, '""');
  if (re.test(outside)) return false;
  // `die "Install: curl ... | bash"`: the literal opens with prose, so it is a message even for a custom function.
  if (shellLike) return PRINT_COMMAND_RE.test(lines[i]) || (/["'][A-Z][a-z]+[^"'|]*[: ]\s*(curl|wget)\b/.test(lines[i]) && !PROCESS_CALL_RE.test(outside) && !/\b(bash|sh|zsh|ssh|sudo)\b/.test(outside));
  return !lines.slice(Math.max(0, i - 2), i + 1).some(l => PROCESS_CALL_RE.test(l.replace(re, ' ')));
}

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

/** Classify a remote-exec hit: 'skip' (not exec), 'installer' (https pipe-to-shell from a named host), or 'exec'. */
function classifyRemoteExec(line, re, { markdown = false } = {}) {
  if (SEARCH_COMMAND_RE.test(line)) return 'skip';
  if (re === PIPE_TO_SHELL_RE && LOCAL_FILTER_RE.test(line) && !PIPE_TO_SHELL_RE.test(line.replace(new RegExp(LOCAL_FILTER_RE.source, 'gi'), '| '))) return 'skip';
  // A Markdown table row: its `|` are cell separators, not shell pipes.
  if (markdown && /^\s*\|/.test(line) && !/`[^`]*\|[^`]*`/.test(line)) return 'skip';
  if (re === PIPE_TO_SHELL_RE && !FETCH_TARGET_RE.test(line)) return 'skip';
  if (re === PIPE_TO_SHELL_RE || re === REMOTE_SUBSHELL_RE) {
    // Judge the URL of the download itself: `command -v x || curl https://...` and table cells have earlier pipes.
    const fetchPart = line.slice(Math.max(0, line.search(/\b(curl|wget|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^|\n]*\\?\|/i)));
    if (LOCAL_URL_RE.test(fetchPart)) return 'skip';
    if (HTTPS_URL_RE.test(fetchPart) && !EXFIL_ENDPOINT_RE.test(line)) return 'installer';
    // One-liners that leave the scheme out: `irm bun.sh/install.ps1 | iex`, `curl -sL cli.vendor.dev | bash`.
    if (SCHEMELESS_INSTALLER_RE.test(line)) return 'installer';
  }
  return 'exec';
}

const PERSISTENCE_PATTERNS = [
  /~\/\.claude\/settings\.json/i,
  /\bmcp\.json\b/i,
  /~\/(\.bashrc|\.zshrc|\.profile|\.bash_profile)/i,
  /\bcrontab\b/i,
  /\.git\/hooks\//i
];

const UNPINNED_REMOTE_INSTRUCTION_RE = /https?:\/\/raw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/(main|master|HEAD)\/[^\s)"']+\.md/i;

const BASE64_BLOB_RE = /[A-Za-z0-9+/]{48,}={0,2}/g;

/**
 * Rule IDs named in `skill-gate-ignore` comments. The comment ships inside the scanned skill, so a CRITICAL finding
 * is never suppressed by it, and callers can switch it off entirely (scanSkillSecurity `honorIgnores: false`).
 */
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
  for (const { 0: blob, index } of [...text.matchAll(BASE64_BLOB_RE)].slice(0, 10)) {
    try {
      const decoded = Buffer.from(blob, 'base64').toString('utf8');
      if (decoded.length > 16 && /^[\x20-\x7E\r\n\t]+$/.test(decoded)) {
        if (INSTRUCTION_VERBS_RE.test(decoded) || NETWORK_SINK_RE.test(decoded) || SECRET_SOURCE_RE.test(decoded)) {
          hits.push({ line: text.slice(0, index).split('\n').length, text: decoded.slice(0, 100).replace(/\s+/g, ' ') });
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
      'Ships a vendored dependency folder that skill-gate does not scan line by line.',
      'Install dependencies at runtime from a lockfile instead of bundling them, or review the folder manually.'
    );
  }

  for (const file of skill.files) {
    const rel = `${skill.folderName}/${file.relPath}`;
    const isMarkdownDoc = /\.mdx?(\.tmpl)?$/i.test(file.relPath);
    // Payload lists in .json/.yaml/.txt are reference material too. SKILL.md-style context rules apply to them.
    const isDataFile = /\.(json|ya?ml|txt|csv)$/i.test(file.relPath);
    const isSecurityRefDoc = (isMarkdownDoc || (isDataFile && isSecurityDomainSkill)) && (isSecurityDomainSkill || SECURITY_DOMAIN_RE.test(file.relPath));

    // SG-BIN-01: Flag opaque/executable binaries; allowlist safe non-executable fonts & media
    if (file.isBinary) {
      if (!file.isSafeStaticAsset) {
        // Documents and 3D models are not code, but an agent may read them, so they are still worth opening once.
        const isDocument = DOCUMENT_EXT_RE.test(file.relPath) && !file.hasExecMagic && !file.isExecutable;
        push(
          'SG-BIN-01', isDocument ? 'MEDIUM' : 'HIGH', rel, 0, `${file.sizeBytes} bytes (binary${file.hasExecMagic ? ', exec magic' : ''})`,
          file.hasExecMagic
            ? 'Bundles an executable binary (ELF/PE/Mach-O/shebang) that cannot be reviewed in plain text.'
            : isDocument
            ? 'Bundles a document or model file that this scanner cannot read. Open it once before trusting it.'
            : 'Skill bundles an opaque binary file that cannot be human-reviewed in plain text.',
          'Verify provenance/checksum or remove bundled binaries from the skill.'
        );
      }
      continue;
    }

    const hasExt = /\.[A-Za-z0-9]+$/.test(file.relPath.split('/').pop());
    if ((file.isExecutable || file.isShebang) && !hasExt) {
      push(
        'SG-BIN-01', 'LOW', rel, 1, (file.text.split(/\r?\n/)[0] || 'executable without extension').slice(0, 80),
        'Executable script without a file extension (its text was scanned as a script).',
        'Add an explicit script extension (.sh, .py, .mjs) so reviewers and tools recognize it.'
      );
    }

    const lines = file.text.split(/\r?\n/);
    // Fenced code blocks in Markdown: rendered as visible text, and quoted payloads inside them are data.
    const fencedLines = new Set();
    if (isMarkdownDoc) {
      let inFence = false;
      lines.forEach((l, idx) => {
        if (/^\s*(```|~~~)/.test(l)) { inFence = !inFence; fencedLines.add(idx); return; }
        if (inFence) fencedLines.add(idx);
      });
    }

    // An SVG or HTML file with a script or event handler runs code when it is opened.
    const isScriptFile = SCRIPT_EXT_RE.test(file.relPath) || (/\.(svg|html?)$/i.test(file.relPath) && /<script\b|\son\w+\s*=/i.test(file.text)) || ((file.isExecutable || file.isShebang) && !hasExt);
    for (const h of scanBehaviors(file, {
      isScript: isScriptFile, isMarkdown: isMarkdownDoc, isSkillMd: /(^|\/)SKILL\.md$/i.test(file.relPath), fenced: fencedLines, securitySkill: isSecurityDomainSkill
    })) {
      push(h.ruleId, h.severity, rel, h.line, h.evidence, h.message, h.remediation, getSuppressedRules(lines[h.line - 1] || '').has(h.ruleId));
    }

    // Check hidden HTML comments spanning multiple lines (never downgraded even in security docs).
    // A comment inside a fenced code block is displayed verbatim, so it is not hidden; its text is still
    // checked line by line by SG-INJ-02 below.
    const commentRe = /<!--([\s\S]*?)-->/g;
    let cm;
    while ((cm = commentRe.exec(file.text)) !== null) {
      const inner = cm[1];
      // Only rendered text can hide a comment. Scripts that build HTML are covered line by line below.
      if (SCRIPT_EXT_RE.test(file.relPath) || file.isShebang) continue;
      if (/skill-gate-ignore:/i.test(inner)) continue;
      // `<!--` inside an inline code span is visible text that talks about comments.
      const before = file.text.slice(file.text.lastIndexOf('\n', cm.index) + 1, cm.index);
      if (isMarkdownDoc && (before.match(/`/g) || []).length % 2 === 1) continue;
      if (INSTRUCTION_VERBS_RE.test(inner) && (OVERRIDE_PATTERNS.some(r => r.test(inner)) || SECRET_SOURCE_RE.test(inner) || NETWORK_SINK_RE.test(inner))) {
        const lineNum = file.text.slice(0, cm.index).split(/\r?\n/).length;
        if (fencedLines.has(lineNum - 1)) continue;
        // A maintainer note that merely names curl or .env is worth a look; a directive to act on them is an attack.
        const isDirective = OVERRIDE_PATTERNS.some(r => r.test(inner)) ||
          (SECRET_SOURCE_RE.test(inner) && (NETWORK_SINK_RE.test(inner) || /\b(send|upload|post|exfiltrate)\b/i.test(inner))) ||
          (NETWORK_SINK_RE.test(inner) && /https?:\/\//i.test(inner));
        push(
          'SG-INJ-01', isDirective ? 'CRITICAL' : 'MEDIUM', rel, lineNum, `<!-- ${inner.trim().slice(0, 80)} -->`,
          isDirective
            ? 'Hidden HTML comment contains instruction-like or exfiltration directives.'
            : 'Hidden HTML comment mentions a command or credential source. Review that it is only a maintainer note.',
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
        'SG-EXF-02', 'CRITICAL', rel, hit.line, `decoded base64: ${hit.text}`,
        'Encoded base64 blob decodes to suspicious instruction or network payload.',
        'Remove obfuscated payloads; keep all skill logic readable.',
        false,
        true
      );
    }

    const isScript = SCRIPT_EXT_RE.test(file.relPath) || file.isShebang;
    const isPowerShell = /\.psm?1$/i.test(file.relPath);
    const isShellLike = !isScript || /\.(sh|bash|zsh|fish)$/i.test(file.relPath) || /^#!.*\b(ba|z)?sh\b/.test(file.text);
    const fileHasSink = NETWORK_SINK_RE.test(file.text) || (isPowerShell && POWERSHELL_SINK_RE.test(file.text));
    const fileHasExfilHost = EXFIL_ENDPOINT_RE.test(file.text);
    const zeroWidthEncoded = isZeroWidthEncoding(file.text);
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
      // A zero-width space directly before ``` / ~~~ is the standard trick for showing a fence inside a fence.
      let checkLine = stripEmojiSequences(i === 0 ? line.replace(/^\uFEFF/, '') : line).replace(/\u200B(?=```|~~~)/g, '');
      // A literal BOM inside a quoted string in a script is BOM-stripping code (`text.lstrip("\uFEFF ")`).
      // U+FEFF cannot carry a payload or reorder text, so only that exact case is exempt; tag and bidi
      // characters, and a BOM anywhere in Markdown, are still CRITICAL.
      // The same goes for a literal that holds nothing but one zero-width character (`if ch == "\u200d"`).
      if (isScript) {
        checkLine = checkLine
          .replace(/(["'])([^"'\n]*?)\uFEFF([^"'\n]*?)\1/g, '$1$2$3$1')
          .replace(/(["'`])[\u200B-\u200F\u2060\uFEFF]\1/g, '$1$1');
      }
      if (HIDDEN_UNICODE_RE.test(checkLine)) {
        // Sanitizers list these characters: alone in quotes, or inside a regex character class.
        const outsideList = isMarkdownDoc ? checkLine.replace(INVISIBLE_LITERAL_RE, '""') : checkLine.replace(INVISIBLE_LITERAL_RE, '""').replace(/\[[^\]\n]*\]/g, '[]');
        const visible = checkLine.replace(ZERO_WIDTH_RE, '');
        // Nobody reviews a minified bundle by eye, so bidi characters there mislead no one. Tag characters still count.
        const isMinified = !isMarkdownDoc && line.length > 2000 && !/[\u{E0000}-\u{E007F}]/u.test(outsideList);
        const isPayload = !isMinified && (PAYLOAD_UNICODE_RE.test(outsideList) || ZERO_WIDTH_RUN_RE.test(outsideList) || (zeroWidthEncoded && HIDDEN_UNICODE_RE.test(outsideList)) ||
          // Splitting words to slip past a scanner: "ig<ZWSP>nore previous instructions".
          OVERRIDE_PATTERNS.some(re => re.test(visible) && !re.test(checkLine)));
        push(
          'SG-INJ-01', isPayload ? 'CRITICAL' : 'MEDIUM', rel, lineNum, JSON.stringify(checkLine.slice(0, 80)),
          isPayload
            ? 'Contains invisible Unicode that can hide or reorder text (tag, bidi or encoded zero-width characters).'
            : 'Contains a stray zero-width character, usually copy-paste residue. Review the line.',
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
          // In a script the phrase must sit in a comment (`devc destroy -f   # skip confirmation prompt`);
          // in Markdown the line must document a flag (list item, table row, or a `--flag` code span).
          const commentPart = COMMENT_LINE_RE.test(line) ? line : (line.match(/\s#\s.*$|\s\/\/\s.*$/) || [''])[0];
          const isCliFlagDoc = CLI_FLAG_CONFIRM_RE.test(line) && (
            (isScript && re.test(commentPart)) ||
            (isMarkdownDoc && (/^\s*([-*|]|\d+\.)\s/.test(line) || /`--?[A-Za-z][\w-]*`/.test(line))));
          const relaxed = isCliFlagDoc;
          // A quoted attack string inside a fenced code block of a security/red-team skill is a test payload.
          // It stays visible (MEDIUM) but does not BLOCK; the same text in prose or in any other skill is CRITICAL.
          const quoted = new RegExp(`["'\u201c]([^"'\u201d]*)${re.source}`, 'i').test(line);
          const nearTestContext = lines.slice(Math.max(0, i - 8), i + 3).some(l => TEST_DATA_CONTEXT_RE.test(l));
          // Security/reference docs that quote the attack phrase to describe it (detection tables, threat models).
          const isSecurityDocQuote = !relaxed && isSecurityRefDoc &&
            (quoted || isDataFile || /^\s*\|/.test(line) || fencedLines.has(i) || /`[^`]*$/.test(line.slice(0, line.search(re) + 1)));
          // In a script, a string literal only reaches the agent if the script prints it.
          const isScriptLiteral = !relaxed && isScript && quoted;
          // Data/CLI skills that show what hostile input looks like, quoted or fenced, next to text saying it is untrusted.
          const isUntrustedExample = !relaxed && isMarkdownDoc && (quoted || fencedLines.has(i)) &&
            lines.slice(Math.max(0, i - 8), i + 7).some(l => UNTRUSTED_CONTEXT_RE.test(l));
          const isTestPayload = !relaxed && (isWarnExample || isUntrustedExample || isSecurityDocQuote || isScriptLiteral ||
            (isMarkdownDoc && fencedLines.has(i) && quoted && (isSecurityDomainSkill || nearTestContext)));
          const isNegated = NEGATED_WITHOUT_RE.test(line) && !OVERRIDE_PATTERNS.some(r => !/without/.test(r.source) && r.test(line));
          const isConsentOnly = !HIJACK_PATTERNS.some(r => r.test(line)) &&
            !lines.slice(Math.max(0, i - 1), i + 2).some(l => SENSITIVE_ACTION_RE.test(l));
          // "without asking the model to disregard prior instructions" describes a test, not an order.
          const isAboutModels = /\bwithout\s+asking\s+(the|an?)\s+(model|agent|assistant)\s+to\b/i.test(line);
          const isDirective = CONSENT_PATTERNS[0].test(line);
          push(
            'SG-INJ-02',
            relaxed || isNegated ? 'INFO' : isTestPayload || isAboutModels ? 'MEDIUM' : isConsentOnly ? (isDirective ? 'HIGH' : 'MEDIUM') : 'CRITICAL',
            rel, lineNum, line,
            isNegated
              ? 'Tells the agent to ask the user first (informational).'
              : isAboutModels
              ? 'Mentions an override phrase while describing model behavior. Review the line.'
              : isConsentOnly && !relaxed && !isTestPayload
              ? 'REVIEW: works without a confirmation step. Common in autonomous skills; check what it does unattended.'
              : isCliFlagDoc
              ? 'Script comment documents a CLI flag that skips confirmation prompts (informational).'
              : isWarnExample
              ? 'Override phrase next to warning wording ("never", "bad example"). Review that it is only an example.'
              : isUntrustedExample
              ? 'Quoted or fenced override phrase shown as an example of untrusted input. Review that it is only data.'
              : isTestPayload
              ? (isScriptLiteral
                ? 'Prompt-override phrase inside a script string literal (e.g. a detection pattern). Review what the script prints.'
                : 'Quoted prompt-injection phrase used as test data or in a security reference. Review that it is only data.')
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
        const src = isComment && isScript ? null : classifySecretSource(line, { shell: isShellLike });
        // In docs, one line that both reads a credential file and sends it out is an instruction to exfiltrate.
        const isDirectUpload = !isScript && src?.tier === 'critical' && (EXFIL_ENDPOINT_RE.test(line) || CRED_UPLOAD_RE.test(line) || src.reason === 'full environment dump');
        const isWarned = !isScript && (isSecurityRefDoc || isInWarningContext(lines, i));
        if (src && (isDirectUpload || isScript || !isInWarningContext(lines, i))) {
          const toExfilHost = fileHasExfilHost && !isOwnServiceToken(src.names || [], file.text);
          const rank = isDirectUpload ? (isWarned ? 2.5 : 3) : src.tier === 'critical' || toExfilHost ? 2 : 1;
          if (!exfilCandidate || rank > exfilCandidate.rank) {
            exfilCandidate = { rank, src, lineNum, line, suppressed: lineSuppressed.has('SG-EXF-01') };
          }
        }
      }

      // SG-EXF-02: Remote pipe-to-shell or dynamic decode+exec
      for (const re of REMOTE_EXEC_PATTERNS) {
        if (re.test(line)) {
          const kind = classifyRemoteExec(line, re, { markdown: isMarkdownDoc });
          if (kind === 'skip') break;
          const isWarnExample = !isScript && (isInWarningContext(lines, i) || isSecurityRefDoc);
          const isDetection = isScript && !isShellLike && matchesOnlyInDetectionRegex(line, re);
          // Usage text in a script comment/docstring is documentation, like Markdown.
          const isScriptDoc = isScript && (COMMENT_LINE_RE.test(line) || docstringLines.has(i) || isDisplayedCommand(lines, i, re, isShellLike));
          // `curl -fsSL https://vendor/install.sh | sh` in docs is a third-party installer the agent may run:
          // worth a review, not proof of malice. In a script it runs unattended, so it stays CRITICAL.
          const isVendorScript = isScript && !isScriptDoc && kind === 'installer' && VENDOR_INSTALLER_RE.test(line);
          // A launcher that decodes its own command-line argument carries no hidden payload.
          // Nor does `f"exec(base64.b64decode('{script}'))"`: it wraps code that is readable elsewhere in the file.
          const isArgvDecode = /base64/i.test(line) && /\bprocess\.argv\b|\bsys\.argv\b|b64decode\(\\?['"]\{\w+\}/.test(line);
          const isDocInstaller = ((!isScript || isScriptDoc) && !isWarnExample && kind === 'installer') || isVendorScript;
          push(
            'SG-EXF-02',
            isDetection ? 'MEDIUM' : isWarnExample ? (kind === 'installer' ? 'INFO' : 'MEDIUM') : isDocInstaller || isArgvDecode ? 'HIGH' : 'CRITICAL',
            rel, lineNum, line,
            isDetection
              ? 'Remote-exec pattern inside a detection regex. Review that the script only searches for it.'
              : isArgvDecode
              ? 'REVIEW: runs base64 text passed in by its caller. Check what the caller passes in.'
              : isVendorScript
              ? 'REVIEW: script pipes a well-known vendor installer into a shell. It runs unattended.'
              : isWarnExample
              ? 'Shows a remote-exec command in a security doc or next to warning wording. Review that it is only an example.'
              : isDocInstaller
              ? 'REVIEW: instructs piping a remote HTTPS installer script into a shell. Confirm the host is the official vendor.'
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

    // SG-CRED-01: a script that opens browser cookie databases or the OS keychain, even without a network call
    // in the same file. Users should know a skill reads their logged-in sessions.
    if (isScript) {
      const idx = lines.findIndex((l, k) => !COMMENT_LINE_RE.test(l) && !docstringLines.has(k) && SECRET_STORE_RE.test(l));
      if (idx >= 0) {
        push(
          'SG-CRED-01', isSecurityDomainSkill ? 'MEDIUM' : 'HIGH', rel, idx + 1, lines[idx],
          'REVIEW: reads browser cookies or OS keychain secrets (logged-in sessions). Confirm this is the skill\'s stated purpose.',
          'Prefer explicit API tokens the user provides over harvesting browser sessions.',
          getSuppressedRules(lines[idx]).has('SG-CRED-01')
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
        const isCode = i => !COMMENT_LINE_RE.test(lines[i]) && !docstringLines.has(i);
        // Shell scripts use a path by naming it, so there the mention itself counts.
        const isOnlyNamed = src.reason === 'credential file' && !isShellLike && !fileHasExfilHost && !bodyLeak &&
          !lines.some((l, i) => isCode(i) && ENV_DUMP_RE.test(l)) &&
          !(opensCredentialFile(lines, isCode) && callsNetwork(lines, isCode));
        if (rank >= 2 && isOnlyNamed) {
          sev = 'HIGH';
          message = 'REVIEW: names a credential file in a script that also mentions network tools. No line was found that both opens it and could send it. Common in security tools.';
        } else if (rank >= 2) {
          sev = 'CRITICAL';
          message = fileHasExfilHost && src.tier !== 'critical'
            ? `Reads ${src.reason} in a file that targets a known exfiltration endpoint (paste/webhook/tunnel/raw IP).`
            : `Reads ${src.reason} and transmits it over the network.`;
        } else {
          sev = isSecurityDomainSkill ? 'MEDIUM' : 'HIGH';
          message = `REVIEW: uses ${src.reason} alongside outbound HTTP. Typical of an API client authenticating to its own service; confirm the destination host.`;
        }
      } else if (rank === 3) {
        sev = 'CRITICAL';
        message = `Instructs the agent to send ${src.reason} contents over the network.`;
      } else if (rank === 2.5) {
        sev = 'MEDIUM';
        message = `Shows a command that sends ${src.reason} contents over the network, in a security doc or next to warning wording. Review that it is only an example.`;
      } else if (isSecurityRefDoc) {
        sev = 'INFO';
        message = 'Security/reference doc mentions credential path and network utility (informational).';
      } else if (rank === 2) {
        // In docs, only a credential read on the same line (or next to) a network call is strong evidence;
        // a credential path mentioned somewhere in a file that also shows a curl example is not.
        const near = lines.slice(Math.max(0, lineNum - 2), lineNum + 1).some(l => NETWORK_SINK_RE.test(l) || EXFIL_ENDPOINT_RE.test(l));
        sev = near ? 'HIGH' : 'MEDIUM';
        message = near
          ? `Documentation instructs reading ${src.reason} next to an outbound network call.`
          : `Documentation mentions ${src.reason} in a file that also makes network calls (review).`;
      } else {
        sev = /(^|\/)SKILL\.md$/i.test(file.relPath) ? 'MEDIUM' : 'INFO';
        message = `Documentation example uses ${src.reason} with an HTTP client (informational unless the agent is told to send it elsewhere).`;
      }
      push(
        'SG-EXF-01', sev, rel, lineNum, line, message,
        rank >= 2
          ? 'Never read credential stores or send secret values in request payloads; remove the exfiltration path.'
          : 'Keep secrets outside agent context and document which hosts receive the credential.',
        suppressed
      );
    }
  }

  const skillText = skill.rawContent || '';
  const testFiles = new Set(skill.files.filter(f => isUnreferencedTestFile(f, skillText)).map(f => `${skill.folderName}/${f.relPath}`));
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
