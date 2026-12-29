// What the scripts of a skill can do, stated without a judgement. Many attacks have no pattern to match, but a notes
// skill that sends data to a server is something a person can weigh.
import { SCRIPT_EXT_RE } from './rules/shared.mjs';

const COMMENT_RE = /^\s*(#|\/\/|\/\*|\*)/;
const RUNS_RE = /\bsubprocess\.\w+\(|\bos\.(system|popen)\(|\bchild_process\b|\bexecSync\(|\bspawn(Sync)?\(|\bStart-Process\b/;
const NETWORK_RE = /\b(requests|httpx)\.(get|post|put|patch|delete|request|Client|AsyncClient)\(|\burlopen\(|\baiohttp\b|\bfetch\(|\baxios\b|\bcurl\s|\bwget\s|\bsocket\.socket\(|\bhttps?\.(get|request)\(|\bInvoke-(WebRequest|RestMethod)\b/;
const SECRET_NAME_RE = /(KEY|TOKEN|SECRET|PASSW|CREDENTIAL)/;
const ENV_NAME_RE = /(?:os\.environ(?:\.get)?\s*[[(]\s*["']|os\.getenv\(\s*["']|process\.env\.|process\.env\[\s*["']|\$\{?|\$env:)([A-Z][A-Z0-9_]{2,})\b/g;
const HOST_RE = /\bhttps?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;
// Names of formats and placeholders, not places that data goes to.
const NOT_A_SERVER_RE = /(^|\.)(example\.(com|org|net)|w3\.org|schemas\.[\w.-]+|json-schema\.org|xmlsoap\.org)$|\.(example|test|invalid|local)$|^(127|0)\./i;

/** Returns { scripts, runsPrograms, network, hosts, secrets } over all scripts; tests and bundled packages are left out. */
export function describeCapabilities(skills) {
  const out = { scripts: 0, runsPrograms: 0, network: 0, hosts: new Set(), secrets: new Set() };
  for (const file of skills.flatMap(s => s.files)) {
    if (!file.text || !(SCRIPT_EXT_RE.test(file.relPath) || file.isShebang) || /(^|\/)(tests?|__tests__|fixtures)\//i.test(file.relPath)) continue;
    const code = file.text.split('\n').filter(l => !COMMENT_RE.test(l)).join('\n');
    out.scripts++;
    if (RUNS_RE.test(code) || /\.(sh|bash|zsh|fish|ps1|bat|cmd)$/i.test(file.relPath)) out.runsPrograms++;
    if (NETWORK_RE.test(code)) {
      out.network++;
      for (const m of code.matchAll(HOST_RE)) if (!NOT_A_SERVER_RE.test(m[1])) out.hosts.add(m[1].toLowerCase());
    }
    for (const m of code.matchAll(ENV_NAME_RE)) if (SECRET_NAME_RE.test(m[1])) out.secrets.add(m[1]);
  }
  return { ...out, hosts: [...out.hosts].sort(), secrets: [...out.secrets].sort() };
}

const list = (items, max = 6) => items.slice(0, max).join(', ') + (items.length > max ? ` and ${items.length - max} more` : '');

/** One or two lines for the terminal report. */
export function formatCapabilities(can) {
  if (!can.scripts) return ['Its scripts: none. The skill is only text, so what it does is what the text tells your agent to do.'];
  const does = [
    can.runsPrograms ? `${can.runsPrograms} run other programs` : '',
    can.network ? `${can.network} use the network${can.hosts.length ? ` (${list(can.hosts)})` : ''}` : '',
    can.secrets.length ? `they read ${list(can.secrets)}` : ''
  ].filter(Boolean);
  return [
    `Its scripts: ${can.scripts}. ${does.length ? `Of these, ${does.join('; ')}.` : 'None was seen to run other programs or use the network.'}`,
    ...(does.length ? ['Does that fit what the skill says it is for? This list is read from the code and can miss things.'] : [])
  ];
}
