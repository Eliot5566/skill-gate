#!/usr/bin/env node
// Show the skill listing that the installed Claude Code really sends, so the L1 numbers can be checked.
// Starts a stand-in API on 127.0.0.1, runs one `claude -p` request against it with a dummy key and an empty
// temporary home folder, and reads the listing from that request. Nothing is sent to Anthropic or billed.
// Usage: node scripts/measure-claude-listing.mjs <folder with skills> [--200k] [--fraction 0.02]
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { discoverSkills } from '../src/parser.mjs';
import { measureSkillTokens } from '../src/tokens.mjs';

const args = process.argv.slice(2);
const target = args[0];
if (!target || target.startsWith('--') || !fs.existsSync(target)) {
  console.error('Usage: node scripts/measure-claude-listing.mjs <folder with skills> [--200k] [--fraction 0.02]');
  process.exit(3);
}
const fraction = args.includes('--fraction') ? Number(args[args.indexOf('--fraction') + 1]) : null;

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-gate-listing-'));
const project = path.join(home, 'project');
const skillsDir = path.join(home, '.claude', 'skills');
fs.mkdirSync(project);
fs.mkdirSync(skillsDir, { recursive: true });
const skills = discoverSkills(target);
for (const s of skills) {
  const text = s.files.find(f => f.relPath === 'SKILL.md').text;
  fs.mkdirSync(path.join(skillsDir, s.name), { recursive: true });
  fs.writeFileSync(path.join(skillsDir, s.name, 'SKILL.md'), text);
}
if (fraction) fs.writeFileSync(path.join(home, '.claude', 'settings.json'), JSON.stringify({ skillListingBudgetFraction: fraction }));

let listing = null;
const findListing = value => {
  if (typeof value === 'string') {
    const at = value.indexOf('The following skills are available');
    if (at >= 0) listing ??= value.slice(at);
  } else if (value && typeof value === 'object') Object.values(value).forEach(findListing);
};
const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', d => { body += d; });
  req.on('end', () => {
    try { findListing(JSON.parse(body)); } catch { /* not a JSON request */ }
    // The request is all we need, so end the run with an error Claude Code does not retry.
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end('{"type":"error","error":{"type":"invalid_request_error","message":"stand-in API"}}');
  });
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

const env = {
  PATH: process.env.PATH, HOME: home, USERPROFILE: home, NO_PROXY: '127.0.0.1', no_proxy: '127.0.0.1',
  ANTHROPIC_BASE_URL: `http://127.0.0.1:${server.address().port}`, ANTHROPIC_API_KEY: 'dummy-local',
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  ...(args.includes('--200k') ? { CLAUDE_CODE_DISABLE_1M_CONTEXT: '1' } : {})
};
await new Promise(resolve => {
  const child = spawn('claude', ['-p', 'hi'], { cwd: project, env, stdio: 'ignore', timeout: 60_000 });
  child.on('error', resolve);
  child.on('exit', resolve);
});
server.close();
fs.rmSync(home, { recursive: true, force: true });
if (!listing) {
  console.error('No skill listing captured. Is Claude Code installed and on PATH?');
  process.exit(1);
}

const names = new Set(skills.map(s => s.name));
const rows = listing.split('\n').filter(l => l.startsWith('- '))
  .map(line => ({ line, name: /^- (\S+?)(?::? |:?$)/.exec(line)?.[1], full: /^- \S+(?: \([^)]*\))?: /.test(line) }));
const group = own => {
  const list = rows.filter(r => names.has(r.name) === own);
  return `${list.length} listed, ${list.filter(r => r.full).length} with a description, ${list.reduce((n, r) => n + r.line.length + 1, 0)} characters`;
};
console.log(execFileSync('claude', ['--version'], { encoding: 'utf8' }).trim());
console.log(`Your skills:     ${group(true)}`);
console.log(`Built-in skills: ${group(false)}`);
console.log(`skill-gate says: ${skills.reduce((n, s) => n + measureSkillTokens(s).listingChars, 0)} characters for your skills before any limit`);
