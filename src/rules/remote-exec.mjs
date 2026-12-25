// SG-EXF-02: remote content that runs in a shell, and payloads hidden in base64.
import { COMMENT_LINE_RE, EXFIL_ENDPOINT_RE, INSTRUCTION_VERBS_RE, NETWORK_SINK_RE, OVERRIDE_PATTERNS, SECRET_SOURCE_RE, isInWarningContext, matchesOnlyInDetectionRegex } from './shared.mjs';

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

const MIN_BLOB = 48;
const BASE64_CHAR = new Uint8Array(128);
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') BASE64_CHAR[ch.charCodeAt(0)] = 1;

/** Runs of 48 or more base64 characters. Skips ahead 48 at a time, so ordinary text costs almost nothing. */
function* base64Blobs(text) {
  const isBase64 = i => BASE64_CHAR[text.charCodeAt(i)] === 1;
  let start = 0; // no blob begins before this
  while (start + MIN_BLOB <= text.length) {
    let i = start + MIN_BLOB - 1;
    while (i >= start && isBase64(i)) i--;
    if (i >= start) { start = i + 1; continue; }
    let end = start + MIN_BLOB;
    while (end < text.length && isBase64(end)) end++;
    yield { blob: text.slice(start, end), index: start };
    start = end + 1;
  }
}

// A web page or drawing packed into a JSON catalog. Its words ("run", "skip") say nothing, so it is something to open.
const MARKUP_RE = /^\s*<(!doctype html|html|svg|\?xml)\b/i;

function checkDecodedBlobs(text) {
  const hits = [];
  for (const { blob, index } of base64Blobs(text)) {
    const decoded = Buffer.from(blob, 'base64').toString('utf8');
    if (decoded.length <= 16 || !/^[\x20-\x7E\r\n\t]+$/.test(decoded)) continue;
    if (INSTRUCTION_VERBS_RE.test(decoded) || NETWORK_SINK_RE.test(decoded) || SECRET_SOURCE_RE.test(decoded)) {
      const isMarkup = MARKUP_RE.test(decoded) && ![...OVERRIDE_PATTERNS, ...REMOTE_EXEC_PATTERNS].some(re => re.test(decoded));
      hits.push({ line: text.slice(0, index).split('\n').length, text: decoded.slice(0, 100).replace(/\s+/g, ' '), isMarkup });
      // Every blob is looked at, so harmless ones cannot push a bad one out of view. Ten findings are enough to report.
      if (hits.length === 10) break;
    }
  }
  return hits;
}

export function checkEncodedPayloads({ file, rel }, push) {
  // Check obfuscated base64 blobs
  const decodedHits = checkDecodedBlobs(file.text);
  for (const hit of decodedHits) {
    push(
      'SG-EXF-02', hit.isMarkup ? 'HIGH' : 'CRITICAL', rel, hit.line, `decoded base64: ${hit.text}`,
      hit.isMarkup
        ? 'REVIEW: a web page or drawing is packed in base64. Decode it and check that it is what the skill says.'
        : 'Encoded base64 blob decodes to suspicious instruction or network payload.',
      'Remove obfuscated payloads; keep all skill logic readable.',
      false,
      true
    );
  }
}

export function checkRemoteExec({ rel, lines, isMarkdownDoc, isScript, isShellLike, isSecurityRefDoc, docstringLines, suppressed }, push) {
  lines.forEach((line, i) => {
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
          rel, i + 1, line,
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
          suppressed(i, 'SG-EXF-02')
        );
        break;
      }
    }
  });
}
