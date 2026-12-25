// `skill-gate measure`: run the same prompt in Claude Code with and without a skill and compare the tokens.
//
// Default: free and local. Claude Code talks to a stand-in API on this machine, so we see the exact request it would
// send. Text size is exact, tokens are estimated.
// --live: real requests with the user's own Claude Code sign-in. Token counts come from the API, so they are Claude's own.
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { estimateTokens } from './tokens.mjs';

const OK_PROMPT = 'Reply with the single word OK.';
// Identical on both sides. No shell and no web access, so a measured skill cannot run its scripts or call out.
const DEFAULT_TOOLS = 'Read,Glob,Grep,Skill';
const SAFE_ARG_RE = /^[\w.,:=[\]-]+$/;

/** Input tokens of one API response, whether they were cached or not. */
export function inputTokens(usage = {}) {
  return (usage.input_tokens || 0) + (usage.cache_creation_input_tokens || 0) + (usage.cache_read_input_tokens || 0);
}

/** Read `claude -p --output-format stream-json` output into one run record. */
export function parseRun(stdout) {
  const events = stdout.split('\n').filter(l => l.startsWith('{')).flatMap(l => { try { return [JSON.parse(l)]; } catch { return []; } });
  const init = events.find(e => e.type === 'system' && e.subtype === 'init');
  const result = events.find(e => e.type === 'result');
  const messages = events.filter(e => e.type === 'assistant' && !e.parent_tool_use_id);
  // One API response arrives as several events with the same id: count its usage once.
  const first = messages.find(e => e.message?.usage);
  const skillsUsed = messages.flatMap(e => e.message?.content || [])
    .filter(b => b.type === 'tool_use' && b.name === 'Skill').map(b => b.input?.skill || b.input?.command || '');
  const usage = result?.usage || {};
  return {
    ok: Boolean(result) && !result.is_error,
    error: result?.is_error ? String(result.result || result.subtype) : result ? null : 'Claude Code returned no result',
    model: init?.model || first?.message?.model || null,
    skillsLoaded: init?.skills || [],
    skillsUsed,
    answer: typeof result?.result === 'string' ? result.result : '',
    firstRequestInput: first ? inputTokens(first.message.usage) : 0,
    input: inputTokens(usage),
    output: usage.output_tokens || 0,
    total: inputTokens(usage) + (usage.output_tokens || 0),
    turns: result?.num_turns || 0,
    costUsd: result?.total_cost_usd ?? null,
    usage
  };
}

export function runClaude({ cwd, env, prompt, args }) {
  return new Promise((resolve, reject) => {
    const windows = process.platform === 'win32';
    const bad = args.find(a => !SAFE_ARG_RE.test(a) && !path.isAbsolute(a));
    if (bad) return reject(new Error(`refusing to pass "${bad}" to Claude Code`));
    // The prompt goes through stdin, so it is never part of a command line.
    const child = spawn('claude', windows ? args.map(a => (/[\s=]/.test(a) ? `"${a}"` : a)) : args, { cwd, env, shell: windows, timeout: 600_000 });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', d => { stdout += d; });
    child.stderr.on('data', d => { stderr += d; });
    child.on('error', err => reject(new Error(err.code === 'ENOENT' ? 'Claude Code is not installed (or not on PATH). See https://code.claude.com/docs' : err.message)));
    child.on('close', () => resolve({ stdout, stderr }));
    child.stdin.on('error', () => {});
    child.stdin.end(prompt);
  });
}

function collectText(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (value && typeof value === 'object') for (const v of Object.values(value)) collectText(v, out);
  return out;
}

/** Exact text of the request Claude Code would send, taken from a stand-in API on 127.0.0.1. */
async function captureRequest({ project, home, prompt, settingsFile }) {
  let main = null;
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', d => { body += d; });
    req.on('end', () => {
      try {
        const json = JSON.parse(body);
        const text = collectText([json.system, json.messages, json.tools]);
        const chars = text.reduce((n, t) => n + t.length, 0);
        if (json.messages && (!main || chars > main.chars)) main = { chars, text: text.join('\n') };
      } catch { /* not a JSON request */ }
      // The request is all we need, so end the run with an error Claude Code does not retry.
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"type":"error","error":{"type":"invalid_request_error","message":"stand-in API"}}');
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const env = {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, TEMP: process.env.TEMP, PATHEXT: process.env.PATHEXT, ComSpec: process.env.ComSpec,
    HOME: home, USERPROFILE: home, NO_PROXY: '127.0.0.1', no_proxy: '127.0.0.1',
    ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}`, ANTHROPIC_API_KEY: 'dummy-local', CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1'
  };
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  try {
    await runClaude({ cwd: project, env, prompt, args: ['-p', '--settings', settingsFile, '--tools', DEFAULT_TOOLS] });
  } finally {
    server.closeAllConnections?.();
    server.close();
  }
  if (!main) throw new Error('Claude Code sent no request to the stand-in API, so nothing could be measured.');
  return main;
}

const median = list => { const s = [...list].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

/**
 * @param {{skills: object[], live?: boolean, task?: string|null, runs?: number, model?: string|null, log?: (s: string) => void}} o
 */
export async function measureSkills({ skills, live = false, task = null, runs = 3, model = null, log = () => {} }) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-measure-'));
  try {
    const project = path.join(work, 'project');
    const home = path.join(work, 'home');
    const skillsDir = path.join(project, '.claude', 'skills');
    const settingsFile = path.join(work, 'settings.json');
    fs.mkdirSync(project);
    fs.mkdirSync(home);
    // Text such as !`command` in a SKILL.md would otherwise run as soon as the skill loads.
    fs.writeFileSync(settingsFile, JSON.stringify({ disableSkillShellExecution: true }));
    const hash = crypto.createHash('sha256');
    const install = on => {
      fs.rmSync(path.join(project, '.claude'), { recursive: true, force: true });
      if (!on) return;
      for (const s of skills) {
        for (const f of s.files) {
          if (f.isBinary || f.unreadable) continue;
          const to = path.join(skillsDir, s.name, f.relPath);
          if (!to.startsWith(skillsDir + path.sep)) continue;
          fs.mkdirSync(path.dirname(to), { recursive: true });
          fs.writeFileSync(to, f.text);
        }
      }
    };
    for (const s of skills) for (const f of s.files) if (!f.isBinary) hash.update(`${s.name}/${f.relPath}\0${f.text}\0`);

    const largest = [...skills].sort((a, b) => b.body.length - a.body.length)[0];
    const usePrompt = `/${largest.name} ${OK_PROMPT}`;
    const version = (await runClaude({ cwd: project, env: process.env, prompt: '', args: ['--version'] })).stdout.trim();
    const report = {
      schemaVersion: '1.0.0', measuredAt: new Date().toISOString(), claudeCode: version, mode: live ? 'live' : 'stand-in',
      skills: skills.map(s => s.name), skillsSha256: hash.digest('hex'), usedSkill: largest.name, task
    };

    if (!live) {
      const shot = async (on, prompt) => {
        install(on);
        const r = await captureRequest({ project, home, prompt, settingsFile });
        return { chars: r.chars, tokens: estimateTokens(r.text) };
      };
      log('Capturing the request without the skill, with it, and when it is used (local, nothing is sent out)…');
      const without = await shot(false, OK_PROMPT);
      const withSkill = await shot(true, OK_PROMPT);
      const used = await shot(true, usePrompt);
      report.request = { without, installed: withSkill, used };
      report.extra = {
        installed: { chars: withSkill.chars - without.chars, tokens: withSkill.tokens - without.tokens },
        used: { chars: used.chars - without.chars, tokens: used.tokens - without.tokens }
      };
      return report;
    }

    const args = ['-p', '--output-format', 'stream-json', '--verbose', '--no-session-persistence', '--strict-mcp-config',
      '--settings', settingsFile, '--tools', DEFAULT_TOOLS, ...(model ? ['--model', model] : [])];
    const shot = async (on, prompt) => {
      install(on);
      const { stdout, stderr } = await runClaude({ cwd: project, env: process.env, prompt, args });
      const r = parseRun(stdout);
      if (!r.ok) throw new Error(`Claude Code could not finish a run: ${r.error || stderr.trim().split('\n').pop()}`);
      return r;
    };
    log('Asking Claude Code for one word: without the skill, with it installed, and with it used…');
    const without = await shot(false, OK_PROMPT);
    const already = skills.filter(s => without.skillsLoaded.includes(s.name)).map(s => s.name);
    if (already.length) {
      throw new Error(`already installed for your user: ${already.join(', ')}. The run without the skill would still load it. Move it out of your skills folder and measure again.`);
    }
    const installed = await shot(true, OK_PROMPT);
    const used = await shot(true, usePrompt);
    if (installed.skillsLoaded.length && !skills.some(s => installed.skillsLoaded.includes(s.name))) {
      throw new Error('Claude Code did not load the skill, so the comparison would be meaningless.');
    }
    report.model = without.model;
    report.request = { without, installed, used };
    report.extra = {
      installed: { tokens: installed.firstRequestInput - without.firstRequestInput },
      used: { tokens: used.firstRequestInput - without.firstRequestInput }
    };
    if (task) {
      report.runs = { without: [], with: [] };
      for (let i = 0; i < runs; i++) {
        // Alternate the order so a warm cache does not favour one side.
        for (const on of i % 2 ? [true, false] : [false, true]) {
          log(`Task run ${i + 1} of ${runs}, ${on ? 'with' : 'without'} the skill…`);
          report.runs[on ? 'with' : 'without'].push(await shot(on, task));
        }
      }
      const side = k => ({
        medianTotal: median(report.runs[k].map(r => r.total)), min: Math.min(...report.runs[k].map(r => r.total)), max: Math.max(...report.runs[k].map(r => r.total)),
        medianOutput: median(report.runs[k].map(r => r.output)), medianTurns: median(report.runs[k].map(r => r.turns)),
        medianCostUsd: report.runs[k].every(r => r.costUsd !== null) ? median(report.runs[k].map(r => r.costUsd)) : null
      });
      const a = side('without');
      const b = side('with');
      report.taskSummary = {
        without: a, with: b, extraTokens: b.medianTotal - a.medianTotal,
        // The two ranges overlap: the difference may just be run-to-run noise.
        conclusive: b.min > a.max || b.max < a.min,
        skillUsedIn: report.runs.with.filter(r => r.skillsUsed.some(n => skills.some(s => n === s.name || n.endsWith(`:${s.name}`)))).length
      };
    }
    return report;
  } finally {
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 3 });
  }
}

export function formatMeasure(r) {
  const n = v => `${v > 0 ? '+' : ''}${Math.round(v).toLocaleString('en-US')}`;
  const abs = v => Math.round(v).toLocaleString('en-US');
  const live = r.mode === 'live';
  const names = r.skills.length > 3 ? `${r.skills.slice(0, 3).join(', ')} and ${r.skills.length - 3} more` : r.skills.join(', ');
  const base = live ? r.request.without.firstRequestInput : r.request.without.tokens;
  const row = (label, total, extra) => `  ${label.padEnd(34)} ${abs(total).padStart(9)}  ${extra}`;
  const total = k => (live ? r.request[k].firstRequestInput : r.request[k].tokens);
  const extra = k => `${n(r.extra[k].tokens)} (${n(100 * r.extra[k].tokens / base)}%)${live ? '' : `, ${n(r.extra[k].chars)} characters`}`;
  const lines = [
    `skill-gate measure: ${names}`,
    live
      ? `${r.claudeCode}, model ${r.model}. Token counts come from the Claude API.`
      : `${r.claudeCode}. Text size is read from the real request, tokens are estimated. Add --live for Claude's own count.`,
    '',
    `[SAME PROMPT, WITH AND WITHOUT]          Input tokens  Extra`,
    row('Without the skill', base, ''),
    row('Installed, not used', total('installed'), extra('installed')),
    row(`Installed and used (${r.usedSkill})`.slice(0, 34), total('used'), extra('used'))
  ];
  if (r.taskSummary) {
    const t = r.taskSummary;
    const money = v => (v === null ? '' : `, $${v.toFixed(4)}`);
    const side = (label, s) => `  ${label.padEnd(10)} median ${abs(s.medianTotal)} tokens (${abs(s.min)} to ${abs(s.max)}), ${abs(s.medianOutput)} of them output, ${s.medianTurns} turn(s)${money(s.medianCostUsd)}`;
    lines.push('', `[SAME TASK, ${r.runs.with.length} RUN(S) EACH]  ${r.task.length > 70 ? `${r.task.slice(0, 69)}…` : r.task}`,
      side('Without', t.without), side('With', t.with),
      `  Difference ${n(t.extraTokens)} tokens per task. Claude used the skill in ${t.skillUsedIn} of ${r.runs.with.length} run(s).`,
      t.conclusive
        ? '  The ranges do not overlap, so the difference is larger than the variation between runs.'
        : '  The ranges overlap, so this difference may be chance. Use more --runs before you rely on it.',
      '  This counts tokens, not quality: compare the answers yourself before you decide.');
  }
  lines.push('', 'Commands and web access were off on both sides, so tokens spent on running the skill\'s scripts are not included.');
  return lines.join('\n');
}
