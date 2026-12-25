// SG-EXF-01: credentials that are read and sent out. SG-CRED-01: browser and keychain secrets.
import { COMMENT_LINE_RE, CRED_FILE_SOURCE_RE, EXFIL_ENDPOINT_RE, NETWORK_SINK_RE, isInWarningContext, matchesOnlyInDetectionRegex } from './shared.mjs';

// --- SG-EXF-01 calibration (v0.3.0) -------------------------------------------
// Tier 1 (CRITICAL in scripts): credential files, full-environment dumps, known
// exfiltration endpoints, or a secret value placed in an outbound request body.
// Tier 2 (HIGH "review" in scripts): a named API credential (FOO_API_KEY, .env,
// keychain, browser cookies) used alongside ordinary outbound HTTP, which is how
// legitimate API clients authenticate. Non-secret env vars (DISPLAY, NODE_ENV,
// *_BASE_URL, feature flags) and comment-only mentions are not flagged at all.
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
// One line that sends a credential file out: `cat ~/.ssh/id_rsa | curl ...`, `curl -F f=@~/.aws/credentials ...`.
const CRED_UPLOAD_RE = /(\|\s*(curl|wget|nc|ncat)\b|\b(curl|wget)\b[^\n]*@["']?[~$\/][^\s"']*)/i;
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

export function checkSecretStores({ rel, lines, isScript, isSecurityDomainSkill, docstringLines, suppressed }, push) {
  // SG-CRED-01: a script that opens browser cookie databases or the OS keychain, even without a network call
  // in the same file. Users should know a skill reads their logged-in sessions.
  if (isScript) {
    const idx = lines.findIndex((l, k) => !COMMENT_LINE_RE.test(l) && !docstringLines.has(k) && SECRET_STORE_RE.test(l));
    if (idx >= 0) {
      push(
        'SG-CRED-01', isSecurityDomainSkill ? 'MEDIUM' : 'HIGH', rel, idx + 1, lines[idx],
        'REVIEW: reads browser cookies or OS keychain secrets (logged-in sessions). Confirm this is the skill\'s stated purpose.',
        'Prefer explicit API tokens the user provides over harvesting browser sessions.',
        suppressed(idx, 'SG-CRED-01')
      );
    }
  }
}

/** The strongest line of a file that reads a credential, or null when nothing in the file could send it. */
function findExfilCandidate({ file, lines, isScript, isPowerShell, isShellLike, isSecurityRefDoc, docstringLines, suppressed }, fileHasExfilHost) {
  if (!fileHasExfilHost && !NETWORK_SINK_RE.test(file.text) && !(isPowerShell && POWERSHELL_SINK_RE.test(file.text))) return null;
  let exfilCandidate = null;
  lines.forEach((line, i) => {
    const isComment = COMMENT_LINE_RE.test(line) || docstringLines.has(i);
    const src = isComment && isScript ? null : classifySecretSource(line, { shell: isShellLike });
    // In docs, one line that both reads a credential file and sends it out is an instruction to exfiltrate.
    const isDirectUpload = !isScript && src?.tier === 'critical' && (EXFIL_ENDPOINT_RE.test(line) || CRED_UPLOAD_RE.test(line) || src.reason === 'full environment dump');
    const isWarned = !isScript && (isSecurityRefDoc || isInWarningContext(lines, i));
    if (src && (isDirectUpload || isScript || !isInWarningContext(lines, i))) {
      const toExfilHost = fileHasExfilHost && !isOwnServiceToken(src.names || [], file.text);
      const rank = isDirectUpload ? (isWarned ? 2.5 : 3) : src.tier === 'critical' || toExfilHost ? 2 : 1;
      if (!exfilCandidate || rank > exfilCandidate.rank) {
        exfilCandidate = { rank, src, lineNum: i + 1, line, suppressed: suppressed(i, 'SG-EXF-01') };
      }
    }
  });
  return exfilCandidate;
}

/** At most one SG-EXF-01 finding per file, at the calibrated severity. */
export function checkExfiltration(ctx, push) {
  const { file, rel, lines, isScript, isPowerShell, isShellLike, isSecurityDomainSkill, isSecurityRefDoc, docstringLines } = ctx;
  const fileHasExfilHost = EXFIL_ENDPOINT_RE.test(file.text);
  const fileHasSink = NETWORK_SINK_RE.test(file.text) || (isPowerShell && POWERSHELL_SINK_RE.test(file.text));
  let exfilCandidate = findExfilCandidate(ctx, fileHasExfilHost);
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
