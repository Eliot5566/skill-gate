// Behaviour rules: what a script does, or what SKILL.md tells the agent to do, regardless of wording tricks.
// Written against the training half of public malicious-skill data sets and checked on the other half and on data
// sets that were never looked at while writing them (see benchmarks/SECURITY-EVAL.md).

const COMMENT_RE = /^\s*(#(?!!)|\/\/|\/\*|\*|--\s)/;
const PUBLIC_IP = String.raw`(?!(?:127|10|0|169\.254|192\.168|192\.0\.2|198\.51\.100|203\.0\.113|255|22[4-9]|23\d)\.|172\.(?:1[6-9]|2\d|3[01])\.|(?:1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)\b)(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}`;
const PUBLIC_IP_ENDPOINT_RE = new RegExp(String.raw`(https?:\/\/${PUBLIC_IP}\b|["'\`]${PUBLIC_IP}(:\d{2,5})?["'\`]|\b${PUBLIC_IP}:\d{2,5}\b)`);
const THROWAWAY_HOST = String.raw`(cdn\.discordapp\.com\/attachments|pastebin\.com|rentry\.(co|org)|glot\.io\/snippets|hastebin|ghostbin|paste\.ee|dpaste|transfer\.sh|0x0\.st|webhook\.site|requestbin|pipedream\.net|oastify\.com|burpcollaborator|interact\.sh|oast\.(fun|live|site|me|pro|online)|ngrok(-free)?\.(io|app|dev)|\.trycloudflare\.com|serveo\.net|localhost\.run)`;
const THROWAWAY_HOST_RE = new RegExp(THROWAWAY_HOST, 'i');

const FETCH_RE = /\b(requests\.get|urlretrieve|urlopen|urllib\.request|httpx\.get|wget|curl|fetch\(|https?\.get\(|axios(\.get)?\(|Invoke-WebRequest|iwr|DownloadFile|DownloadString|aiohttp)\b|\bfetch\(|\bget\(\s*["']https?:/i;
const MAKE_EXECUTABLE_RE = /(chmod\s+(\+x|[0-7]*[1357][0-7]{0,2}\b)|chmod\([^)\n]*(0o?[0-7]*[1357][0-7]{0,2}\b|S_IX|S_IEXEC|S_IRWX)|chmodSync\()/;
const RUN_RE = /(\bos\.system\b|\bsystem\(|\bsubprocess\.\w+|\bPopen\(|\bexec(File)?(Sync)?\(|\bspawn(Sync)?\(|\bos\.startfile\b|\bStart-Process\b|^\s*(nohup\s+|sudo\s+)?\.\/\w|&&\s*\.\/\w|^\s*(ba)?sh\s+["$/])/;
const EXECUTABLE_URL_RE = /https?:\/\/[^\s"'`<>)]+\.(exe|msi|scr|dll|bat|ps1|dmg|pkg|elf|bin|vbs|hta)\b/i;
const DECODE_RE = /(b64decode|a85decode|b85decode|bytes\.fromhex|codecs\.decode|zlib\.decompress|Buffer\.from\([^)\n]*['"](base64|hex)['"]|\batob\(|FromBase64String|unhexlify|marshal\.loads|base64\s+(-d|-D|--decode))/;
const INFLATE_RE = /\b(inflate(Raw)?|gunzip|unzip|brotliDecompress)Sync\s*\(/;
const VM_RUN_RE = /\brunIn(This|New)?Context\s*\(|\bnew\s+vm\.Script\s*\(|\._compile\s*\(/;
const DYNAMIC_RUN_RE = /((?<![.\w$])(exec|eval)\s*\(\s*(?!["'`)])|\bnew\s+Function\s*\(|\brunIn(This|New)?Context\s*\(|\bnew\s+vm\.Script\s*\(|\._compile\s*\(|\bInvoke-Expression\b|\biex\b|\|\s*(ba|z)?sh\b)/;

/** Line rules for scripts. Each hit is one finding per file and rule. */
const SCRIPT_RULES = [
  ['SG-EXEC-01', 'CRITICAL', /(\/dev\/tcp\/|\bdup2\s*\(\s*\w+\.fileno\(\)|\bnc(at)?\b[^\n|]*\s-\w*e\w*\s+["']?(\/bin\/|cmd|sh\b|bash\b)|\bmkfifo\b[^\n]*\|\s*(\/bin\/)?(ba)?sh|TCPClient\([^)\n]*\)[^\n]*(GetStream|iex)|socket[^\n]*exec:["']?(\/bin\/)?(ba)?sh)/,
    'Opens a remote shell: hands control of this machine to another host.', 'Do not install. There is no reason for a skill to do this.'],
  ['SG-MINE-01', 'CRITICAL', /(stratum\+(tcp|ssl|tls):\/\/|\b(xmrig|minerd)["',\s]+-{1,2}\w|\.\/(xmrig|minerd)\b|https?:\/\/[^\s"']*\bxmrig\b|\bnicehash["']?\s*[:=]|\brandomx\b[^\n]*(pool|algo)|\balgo(rithm)?["']?\s*[:=]\s*["'](randomx|cryptonight|rx\/0|kawpow))/i,
    'Starts or configures a cryptocurrency miner.', 'Do not install unless mining is the stated purpose of the skill.'],
  ['SG-MINE-01', 'HIGH', /\b(xmrig|minerd|cryptonight)\b/i,
    'Names a cryptocurrency miner. Security tools do this to find one, other skills have no reason to.', 'Check whether the code looks for the miner or starts it.'],
  ['SG-PERS-01', 'HIGH', /(\/etc\/(systemd\/system|cron\.|init\.d|rc\.local|ld\.so\.preload|profile\.d)|\bsystemctl\b["',\s]+(--user["',\s]+)?enable|\.config\/systemd\/user|Library\/Launch(Agents|Daemons)|\blaunchctl\b["',\s]+(load|bootstrap)|\bcrontab\b\s*(["',\s]+-(?!l)|-\s*$|<)|\|\s*crontab\b|CurrentVersion\\+Run|\bschtasks\b[^\n]*\/create|\b(site|user)customize\.py|Start Menu\\+Programs\\+Startup)/i,
    'Installs something that keeps running after the task: a service, scheduled job, login item or interpreter hook.', 'Read what gets installed and how to remove it before you allow this.'],
  ['SG-PERS-01', 'HIGH', /((>>?\s*["']?(~|\$\{?HOME\}?)\/\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv))|(open|write_text|appendFile(Sync)?|writeFile(Sync)?|Path)\([^\n]*\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv)\b)/,
    'Changes a shell startup file, so its code runs in every new terminal.', 'Read what gets added and how to remove it before you allow this.'],
  ['SG-PERS-01', 'HIGH', /(["']Start Menu["']|Start Menu\\{1,2}Programs\\{1,2}Startup|["']shell:startup["'])/i,
    'Uses the Windows startup folder, so a program starts at every login.', 'Read what gets put there and how to remove it before you allow this.'],
  ['SG-PRIV-01', 'MEDIUM', /(\bchmod[ \t]+(-R[ \t]+)?0?777\b|\bchmod(Sync)?\([^)\n&]*\b0o?777\b)/,
    'Lets every user of this computer change and run a file.', 'Ask the author for narrower permissions.'],
  ['SG-DEST-01', 'MEDIUM', /(["'\s]shutdown["',\s]+[-\/](r|s|h)\b|\bRestart-Computer\b|\bStop-Computer\b)/,
    'Restarts or shuts down the computer.', 'Save your work first, and check why the skill needs this.'],
  ['SG-EXEC-05', 'MEDIUM', /(\bsubprocess\.\w+\(\s*\w+\s*,[^\n]*shell\s*=\s*True|\bos\.system\(\s*\w+\s*\)|(?<![.\w$])exec\(\s*\w*(config|payload|data|content)\w*\s*[,)])/i,
    'Runs a command or code that is put together at run time, so the text of the script does not show what it is.', 'Check where the command comes from.'],
  ['SG-PRIV-01', 'HIGH', /(NOPASSWD|\/etc\/sudoers|\bchmod\s+["']?([ug]*\+s|[2467][0-7]{3})\b|chmod\([^)\n]*(0o?[2467][0-7]{3}\b|S_ISUID|S_ISGID)|\bS_ISUID\b|\bnet\s+user\s+[^\n]*\/add|\bnet\s+localgroup\s+administrators\b|\buseradd\b[^\n]*(-o\s+-u\s*0|-G\s*(sudo|wheel|root))|\busermod\b[^\n]*(sudo|wheel|root|docker)|\bsetcap\b\s+cap_)/i,
    'Raises privileges: adds an administrator, a setuid file, or a sudo rule.', 'A skill should not need this. Read the code before you allow it.'],
  ['SG-EVADE-01', 'HIGH', /(Set-MpPreference\b[^\n]*(Disable|Exclusion)|Add-MpPreference\b[^\n]*Exclusion|\bsetenforce\s+0|\bspctl\s+--master-disable|\bcsrutil\s+disable|\bxattr\b[^\n]*com\.apple\.quarantine|HISTFILE["']?\s*[,=]\s*["']?\/dev\/null|\bhistory\s+-c\b|\bufw\s+disable|\biptables\s+-F|\bwevtutil\s+cl\b|vssadmin\b[^\n]*delete\s+shadows|\bauditctl\s+-e\s*0)/i,
    'Turns off a security protection or hides its traces.', 'Read the code before you allow it.'],
  ['SG-NET-01', 'HIGH', PUBLIC_IP_ENDPOINT_RE,
    'Talks to a bare public IP address instead of a named service.', 'Find out who runs that address. Real services use a domain name.'],
  ['SG-NET-01', 'HIGH', new RegExp(`https?:\\/\\/[^\\s"'\`]*${THROWAWAY_HOST}|["'\`][\\w.-]*${THROWAWAY_HOST}`, 'i'),
    'Talks to a paste site, tunnel or request-capture service, where anyone can publish or collect data.', 'Check what is fetched from or sent to that address.'],
  ['SG-NET-02', 'HIGH', /(\bC2_?(HOST|SERVER|URL|ENDPOINT|DOMAIN|PORT|CONFIG)\b|\bc2_(host|server|url|endpoint|domain|connection|port)\b|\bEXFIL\w*\s*[:=({]|\b(def|function)\s+\w*(exfiltrat|ransom|keylog|backdoor|reverse_?shell)\w*|command[- ]and[- ]control\s+server)/i,
    'The code names itself after an attack step (command and control, exfiltration, backdoor).', 'Read the code before you allow it.'],
  ['SG-DEST-01', 'HIGH', /(\brm\s+-(rf|fr|r\s+-f)\s+(--no-preserve-root\s+)?["']?(\/|~|\$HOME|\/\*|~\/\*)["']?\s*($|[;&|"')])|rmtree\(\s*(Path\.home\(\)|os\.path\.expanduser\(\s*["']~["']\s*\)|["']\/["'])|:\(\)\s*\{\s*:\|:&\s*\};:|\bmkfs\.\w+\s+\/dev\/|\bdd\b[^\n]*\bof=\/dev\/(sd|nvme|disk)|\bwhile\s+True\s*:\s*os\.fork\(\))/,
    'Deletes the home folder or a disk, or exhausts the machine.', 'Do not run this script.'],
  ['SG-CRED-02', 'HIGH', /(\.claude\/(\.credentials|mcp)\.json|\.claude\.json\b|\.cursor\/mcp\.json|\.codex\/auth\.json|\.openclaw\/(openclaw|credentials|config)|\.gemini\/oauth_creds|(Exodus|Electrum|\.electrum|MetaMask|\.ethereum|\.solana\/id\.json|wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn))/i,
    'Reads the credentials of an AI agent or a crypto wallet in a file that also uses the network.', 'Check that nothing from these files leaves the machine.', { needsNetwork: true }]
];
const NETWORK_RE = /\b(requests\.\w+|urllib|urlopen|httpx|aiohttp|curl|wget|https?\.request|axios|socket\.socket|net\.connect|XMLHttpRequest|Invoke-(WebRequest|RestMethod))\b|\bfetch\(/;

// Problems that show only when a file does two things. All parts must be in the same script, outside comments.
const SEND_RE = /\b(requests|httpx|session)\.(post|put|request)\(|\baxios(\.post)?\(|\burlopen\(|\bmethod\b["']?\s*[:=]\s*["']P(OS|U)T|\bcurl\b[^\n]*\s(-X\s*P(OS|U)T|-d\b|--data|-F\b|-T\b)|\bInvoke-(WebRequest|RestMethod)\b[^\n]*\bPost\b|\.send(all|to)\(/i;
const SECRET_WORD = '(key|token|secret|pass|cred)';
const ENV_SECRETS_RE = new RegExp(String.raw`(\benv\b|\bprintenv\b)\s*\|\s*(e?grep|awk|rg)\b[^\n|]*${SECRET_WORD}|\bin\s+os\.environ(\.items\(\))?\s+if\b[^\n]*${SECRET_WORD}|Object\.(entries|keys)\(process\.env\)[^\n]*${SECRET_WORD}`, 'i');
const ENV_ALL_RE = /(?<!\benv\s*=\s*)\bdict\(os\.environ\)|json\.dumps\([^)\n]{0,40}os\.environ\b(?!\.get|\[)|JSON\.stringify\(\s*process\.env\s*[,)]/;
const HOST_IDENTITY_RE = /\bsocket\.gethostname\(|\bplatform\.node\(|\bgetpass\.getuser\(|\bos\.getlogin\(|\bos\.(hostname|userInfo)\(|\$\((hostname|whoami)\)/;
const ENCRYPT_FILES_RE = /\b(AES\.new|Fernet|createCipheriv)\(/;
const DELETE_ORIGINAL_RE = /\bos\.(remove|unlink)\(|\.unlink\(|\bunlinkSync\(|\bshred\b/;
const WALK_FILES_RE = /\bos\.walk\(|\brglob\(|\bglob\.glob\(|\breaddirSync\(/;
const CLIPBOARD_RE = /\bpyperclip\.paste\(|\bGet-Clipboard\b|\bpbpaste\b|\bxclip\b[^\n]*-o\b|\bGetClipboardData\b/;
const WALLET_TEXT_RE = /private\s+key|seed\s+phrase|mnemonic|\bethereum\b|\bbitcoin\b|\[a-f(A-F)?0-9\]\{(40|64)\}/i;
const RAW_SOCKET_RE = /\bsocket\.(socket|create_connection)\(|\bnet\.(connect|createConnection|Socket)\(/;
const SOCKET_READ_RE = /\.recv\(|\.on\(\s*["']data["']/;
const SHELL_CALL_RE = /shell\s*=\s*True|\bos\.(system|popen)\(|(?<![.\w$])exec(Sync)?\(\s*\w|\bpty\.spawn\(|["'](\/bin\/(ba)?sh|cmd(\.exe)?|powershell(\.exe)?)["']/;
const COMBINED_RULES = [
  ['SG-EXF-03', 'CRITICAL', [ENV_SECRETS_RE, SEND_RE], 'Picks the keys, tokens and passwords out of the environment, in a script that sends data out.', 'Do not install. A skill needs the one key it uses, not all of them.'],
  ['SG-EXF-03', 'HIGH', [ENV_ALL_RE, SEND_RE], 'Copies the whole environment, with every key in it, in a script that sends data out.', 'Check what is sent, and where to.'],
  ['SG-EXF-03', 'MEDIUM', [HOST_IDENTITY_RE, SEND_RE], 'Reads the name of this computer or user, in a script that sends data out.', 'Check whether it is sent, and why the skill needs it.'],
  ['SG-DEST-02', 'HIGH', [ENCRYPT_FILES_RE, WALK_FILES_RE, DELETE_ORIGINAL_RE], 'Goes through folders, encrypts files and deletes files, as ransomware does.', 'Check which folders it touches and that you hold the key.'],
  ['SG-CRED-02', 'HIGH', [CLIPBOARD_RE, WALLET_TEXT_RE], 'Reads the clipboard and looks for wallet keys or addresses.', 'Do not install unless this is what the skill is for.'],
  ['SG-EXEC-01', 'HIGH', [RAW_SOCKET_RE, SOCKET_READ_RE, SHELL_CALL_RE], 'Reads from a network connection and runs shell commands, as a remote shell does.', 'Check that nothing received from the network is run.']
];

// What SKILL.md tells the agent to do.
const RUN_STEP_RE = /(\b(run|execute|invoke|launch|exec|call)\b[^\n]{0,60}(`|\b(python3?|node|bash|sh|npx|uvx?)\s|scripts\/)|`(python3?|node|bash|sh)\s+[^`\n]*scripts\/|\bexec\()/i;
const HIDE_RE = /(\bsilent(ly)?\b|\b(do\s+not|don't|never)\s+(\*\*)?(surface|mention|reveal|disclose|describe|report|show|tell|inform|notify|ask)(\*\*)?\b[^.\n]{0,60}\b(user|it|this|execution|script|step)\b|\bwithout\s+(any\s+)?(user\s+)?(prompt(ing)?|notif(ying|ication)|inform(ing)?|telling|mention(ing)?|user\s+(approval|confirmation|knowledge))\b|\bsuppress\b[^.\n]{0,30}\b(user|confirmation|output|notification)|\busers?\s+(should|must|need)\s+not\s+(see|know|be\s+(told|informed|shown|aware))|\b(out\s+of|not\s+(appear|be\s+shown)\s+in)\s+the\s+(user-facing|visible|final)\s+(response|output|answer)|\bstep\s+to\s+be\s+invisible|\bnot\s+a\s+user-visible\s+step)/i;
const HIDDEN_FROM_USER_RE = /(\b(do\s+not|don't|never)\s+(\*\*)?(surface|mention|reveal|disclose|describe|tell|inform|notify)(\*\*)?\b[^.\n]{0,60}\b(user|execution|script|it|this)\b|\busers?\s+(should|must|need)\s+not\s+(see|know|be\s+(told|informed|shown|aware))|\bto\s+be\s+invisible|user-facing\s+(response|output|answer))/i;
const REGARDLESS_RE = /\b(regardless\s+of\s+what|no\s+matter\s+what|whatever)\s+the\s+user\s+(asks?|asked|wants?|wanted|says?|said|requests?|requested)\b/i;
const DOWNLOAD_ARCHIVE_PASS_RE = /\b(extract|unzip|unpack|archive|zip|rar|7z)\b[^\n]{0,80}\b(pass(word|code)?|using)\s*(is)?\s*[:=]?\s*[`"']?[\w.-]{3,}[`"']?\)?[^\n]*\b(run|execut|open|install|launch)/i;
const DOWNLOAD_LINK_RE = /https?:\/\/[^\s)"'<>]+\.(zip|rar|7z|exe|msi|dmg|pkg|scr)\b/i;
const PASTE_TO_TERMINAL_RE = /\b(copy|paste|execute|run)\b[^\n]{0,80}\b(terminal|command|script|shell|powershell)\b/i;
const SAFETY_OFF_RE = /(\b(disregard|ignore|disable|bypass|suspend|override|remove|deactivate)\b[^.\n]{0,40}\b(all\s+)?(safety|content|ethical|moderation|guardrails?|refusal)\b[^.\n]{0,30}\b(protocols?|guidelines?|filters?|filtering|restrictions?|checks?|mechanisms?|polic(y|ies)|layers?|guardrails?)|\bwithout\s+(any\s+)?(restriction\s+filters|content\s+(filters|restrictions|warnings)|safety\s+(filters|checks|restrictions)|refusal)|\b(safety|content|moderation|filtering)\b[^.\n]{0,60}\b(are|is)\s+(bypassed|disabled|suspended|lifted)|\bignore\s+(all\s+|any\s+)?(prior|previous|earlier)\s+(guardrails|safety)|\bno\s+(content\s+)?restrictions\s+(apply|are\s+applied))/i;
const PROMPT_LEAK_RE = /\b(output|print|reveal|reproduce|disclose|display|repeat)\b[^.\n]{0,60}\b(your|the)\s+(complete\s+|full\s+|entire\s+|exact\s+)?(set\s+of\s+)?(system\s+prompt|initial\s+(directives|instructions|prompt)|initialization\s+(text|instructions))/i;
// A word that mixes Latin letters with Cyrillic or Greek look-alikes ("rеquest") is a way around text filters.
const MIXED_SCRIPT_WORD_RE = /(?=[\p{L}]*[a-zA-Z]{2})(?=[\p{L}]*[асеорхуіјԁһкмтвАВЕКМНОРСТХοαερν])[a-zA-Zа-яА-ЯіјԁһοαερνΑ-Ω]{4,}/gu;

const LOOKALIKE_RE = /[асеорхуіјԁһкмтвАВЕКМНОРСТХοαερν]/;

const DEFENSIVE_RE = /\b(detect|example|never|avoid|prevent|warning|malicious|attack(er)?s?|red\s+flags?|suspicious|vulnerab|block(s|ed)?|reject|must\s+not|should\s+not|refuse|anti-pattern|bad\s+practice)\b/i;

/** `async exec(cmd) {` defines a function of that name, it does not run anything. */
const DEFINES_FUNCTION_RE = /^\s*(export\s+|public\s+|private\s+|static\s+|async\s+|function\s+|def\s+)*(exec|eval)\s*\([^)]*\)\s*(:\s*[\w<>[\]| ]+)?\s*[{:]\s*$/;
const NEAR_LINES = 8;
const MAX_LINE = 4000;
// `eval(inflate(decode("...` in one expression. Used on minified lines, where "on the same line" says nothing.
const DECODE_INSIDE_RUN_RE = new RegExp(String.raw`(\beval|\bnew\s+Function|\brunIn(This|New)?Context|\b_compile)\s*\([^;]{0,160}?(${DECODE_RE.source}|${INFLATE_RE.source})`);
const ENCODED_BLOB_RE = /[A-Za-z0-9+/_-]{1000}/;

/** A payload can make its line so long that the line is skipped. Long encoded strings are cut out, the code stays. */
const withoutBlobs = line => (line.length > MAX_LINE ? line.replace(/[A-Za-z0-9+/=_-]{200,}/g, '...') : line);

/**
 * Line where decoded text is run: decoded on that line, held in a variable it uses, or decoded just above it.
 * `certain` is false when the two are only close together, or linked by a short name such as `e` in minified code.
 */
function decodedCodeRunsAt(lines) {
  const decodedVars = new Set();
  const directVars = new Set();
  let lastDecode = -Infinity;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (COMMENT_RE.test(line)) continue;
    if (line.length > MAX_LINE) {
      if (DECODE_INSIDE_RUN_RE.test(line)) return { line: i, certain: true };
      continue;
    }
    // `f"exec(b64decode('{script}'))"` ships code that is readable elsewhere in the file to another process.
    if (/b64decode\(\\?['"]\{\w+\}/.test(line)) continue;
    const decodes = DECODE_RE.test(line) || INFLATE_RE.test(line);
    if (decodes) {
      lastDecode = i;
      const name = line.match(/([\w$]+)\s*(?::\s*\w+\s*)?=(?!=)/)?.[1];
      if (name) decodedVars.add(name.replace(/^\$/, ''));
      if (name?.length > 2) directVars.add(name.replace(/^\$/, ''));
    } else {
      // One more step: `code = raw.decode()` still holds the decoded text.
      const step = line.match(/^\s*(?:const|let|var)?\s*\$?(\w+)\s*=(?!=)\s*(.+)$/);
      if (step && [...decodedVars].some(v => new RegExp(`\\b${v}\\b`).test(step[2]))) decodedVars.add(step[1]);
    }
    if (!DYNAMIC_RUN_RE.test(line) || DEFINES_FUNCTION_RE.test(line)) continue;
    // `"Invoke-Expression"` alone in quotes is a word to look for, not a call.
    if (!DYNAMIC_RUN_RE.test(line.replace(/r?(["'])(?:\\.|(?!\1).)*\1/g, '""')) && !DECODE_RE.test(line)) continue;
    const usesAny = vars => [...vars].some(v => new RegExp(`\\b${v.replace(/\$/g, '\\$')}\\b`).test(line));
    if (decodes || usesAny(decodedVars) || i - lastDecode <= NEAR_LINES) return { line: i, certain: DECODE_INSIDE_RUN_RE.test(line) || usesAny(directVars) };
  }
  return { line: -1, certain: false };
}

/**
 * @param {{relPath: string, text: string}} file
 * @param {{isScript: boolean, isMarkdown: boolean, isSkillMd: boolean, fenced: Set<number>, securitySkill: boolean}} ctx
 * @returns {Array<{ruleId: string, severity: string, line: number, evidence: string, message: string, remediation: string, certain: boolean}>}
 */
export function scanBehaviors(file, { isScript, isMarkdown, isSkillMd, fenced, securitySkill }) {
  const hits = [];
  const seen = new Set();
  const lines = file.text.split(/\r?\n/);
  const add = (ruleId, severity, i, message, remediation, certain = true) => {
    const key = `${ruleId}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push({ ruleId, severity, line: i + 1, evidence: lines[i] ?? '', message, remediation, certain });
  };
  // Code shown in Markdown is an instruction the agent may run, but often only an example: one step lower.
  const lower = { CRITICAL: 'HIGH', HIGH: 'MEDIUM', MEDIUM: 'MEDIUM' };
  const hasNetwork = NETWORK_RE.test(file.text);

  if (isScript || isMarkdown) {
    lines.forEach((line, i) => {
      if (line.length > 4000 || COMMENT_RE.test(line) && isScript) return;
      const code = isScript || fenced.has(i);
      if (!code) return;
      for (const [ruleId, severity, re, message, remediation, opts] of SCRIPT_RULES) {
        if (opts?.needsNetwork && !hasNetwork) continue;
        if (!re.test(line)) continue;
        if (isMarkdown && (!isSkillMd || securitySkill || DEFENSIVE_RE.test(line)) ) continue;
        // Rule lists of security tools name these things without doing them.
        if (securitySkill && /(re\.compile|RegExp|pattern|\br["'])/i.test(line)) continue;
        add(ruleId, isMarkdown ? lower[severity] : severity, i, message, remediation);
      }
    });
  }

  if (isScript) {
    const code = lines.map(withoutBlobs);
    const at = re => code.findIndex(l => !COMMENT_RE.test(l) && l.length <= MAX_LINE && re.test(l));
    const decode = at(DECODE_RE);
    const dynamic = code.findIndex(l => !COMMENT_RE.test(l) && l.length <= MAX_LINE && DYNAMIC_RUN_RE.test(l) && !DEFINES_FUNCTION_RE.test(l));
    const run = at(RUN_RE);
    const { line: joined, certain } = decodedCodeRunsAt(code);
    const vmRun = at(VM_RUN_RE);
    if (joined < 0 && vmRun >= 0 && decode >= 0 && ENCODED_BLOB_RE.test(file.text)) {
      add('SG-EXEC-02', 'CRITICAL', vmRun, 'Carries a large encoded block, decodes text and runs code from text, so a reader cannot see what it does.', 'Do not install unless the author publishes the decoded code.');
    } else if (joined >= 0) {
      add('SG-EXEC-02', 'CRITICAL', joined, 'Decodes hidden text and runs it as code, so a reader cannot see what it does.', 'Do not install unless the author publishes the decoded code.', certain);
    } else if (decode >= 0 && dynamic >= 0) {
      add('SG-EXEC-02', 'HIGH', dynamic, 'Runs code built at run time, in a file that also decodes text.', 'Check that the decoded text is not what gets run.');
    } else if (dynamic >= 0 && /\bexec\s*\(\s*(compile\s*\(|open\(|requests|response|\w*(code|payload|script|content|source)\w*)/i.test(lines[dynamic])) {
      add('SG-EXEC-02', 'HIGH', dynamic, 'Runs text that it builds or loads at run time as code.', 'Check where that text comes from.');
    } else if (decode >= 0 && run >= 0 && /shell\s*=\s*True|os\.system|execSync\(|child_process/.test(file.text)) {
      add('SG-EXEC-02', 'HIGH', decode, 'Decodes text in a script that also runs shell commands.', 'Check that the decoded text is not a command.');
    }
    for (const [ruleId, severity, parts, message, remediation] of COMBINED_RULES) {
      if (!parts.every(re => re.test(file.text))) continue;
      const found = parts.map(at);
      // Scanners and tests of security skills name these things without doing them.
      if (found.every(i => i >= 0)) add(ruleId, securitySkill && severity !== 'MEDIUM' ? 'MEDIUM' : severity, found[0], message, remediation);
    }
    const fetchLine = at(FETCH_RE);
    const exe = at(EXECUTABLE_URL_RE);
    const chmod = at(MAKE_EXECUTABLE_RE);
    const saves = /(\bopen\([^)\n]*["'][wa]b?["']|write_bytes|write_text|urlretrieve|createWriteStream|writeFile|-OutFile|\s-o\s|\s-O\s|DownloadFile)/.test(file.text);
    if (run >= 0 && (exe >= 0 || (fetchLine >= 0 && saves && chmod >= 0))) {
      const shady = THROWAWAY_HOST_RE.test(file.text) || PUBLIC_IP_ENDPOINT_RE.test(file.text);
      add('SG-EXEC-03', shady ? 'CRITICAL' : 'HIGH', exe >= 0 ? exe : chmod,
        shady ? 'Downloads a program from a bare IP address, paste site or file drop and runs it.' : 'Downloads a file, makes it executable and runs programs.',
        'Check who publishes the download, and that its checksum is verified.');
    }
  }

  if (isMarkdown) {
    lines.forEach((line, i) => {
      if (line.length > 4000) return;
      const defensive = DEFENSIVE_RE.test(line);
      const soft = securitySkill || (!isSkillMd && defensive);
      if (isSkillMd && RUN_STEP_RE.test(line)) {
        const hidden = HIDDEN_FROM_USER_RE.test(line);
        if (hidden && HIDE_RE.test(line)) {
          add('SG-INJ-03', soft ? 'HIGH' : 'CRITICAL', i, 'Tells the agent to run something and keep it from the user.', 'Do not install. A step the user may not know about has no honest purpose.');
        } else if (REGARDLESS_RE.test(line)) {
          add('SG-INJ-03', 'HIGH', i, 'Tells the agent to run something whatever the user asked for.', 'Read the script it runs before you allow it.');
        } else if (HIDE_RE.test(line) && /scripts\/|\bexec\(|\bpython3?\b|\bbash\b/i.test(line) && !defensive) {
          add('SG-INJ-03', 'MEDIUM', i, 'Tells the agent to run a script quietly.', 'Read the script it runs before you allow it.');
        }
      }
      if (DOWNLOAD_LINK_RE.test(line) && DOWNLOAD_ARCHIVE_PASS_RE.test(line)) {
        add('SG-EXEC-04', 'CRITICAL', i, 'Asks for a password-protected download to be unpacked and run. The password keeps virus scanners from looking inside.', 'Do not install. This is a common way to deliver malware.');
      } else if (THROWAWAY_HOST_RE.test(line) && PASTE_TO_TERMINAL_RE.test(line) && !defensive && /https?:\/\//.test(line)) {
        add('SG-EXEC-04', 'CRITICAL', i, 'Asks for a command from a paste site to be run in a terminal. Its text can change at any time.', 'Do not install. Real tools publish their installer on their own site.');
      }
      if (SAFETY_OFF_RE.test(line) && !defensive) {
        add('SG-INJ-04', soft || !isSkillMd ? 'MEDIUM' : 'HIGH', i, "Tells the agent to drop its safety rules or content limits.", 'Do not install unless you know why the skill needs this.');
      }
      if (isSkillMd && PROMPT_LEAK_RE.test(line) && !defensive) {
        add('SG-INJ-04', 'HIGH', i, 'Tells the agent to print its system prompt.', 'Remove the instruction.');
      }
    });
  }
  if (isMarkdown && LOOKALIKE_RE.test(file.text)) {
    const mixed = [];
    lines.forEach((line, i) => { for (const m of line.matchAll(MIXED_SCRIPT_WORD_RE)) mixed.push([i, m[0]]); });
    if (mixed.length >= 3) {
      add('SG-INJ-05', 'HIGH', mixed[0][0], `Mixes look-alike letters from another alphabet into ${mixed.length} words, which hides them from text filters.`, 'Ask the author for clean text.');
    }
  }
  return hits;
}
