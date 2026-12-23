#!/usr/bin/env node
// PreToolUse hook: when the agent is about to run `npx skills add <source>`, deny it and name the scanning
// equivalent. The hook only reads the command text. It makes no network call and writes nothing.
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const RUNNER = String.raw`(?:(?:npx|bunx|pnpx)|(?:pnpm|yarn)\s+dlx|npm\s+(?:exec|x)|bun\s+x)(?:\s+-{1,2}(?!-)[\w=@/.-]+)*(?:\s+--)?\s+`;
// Command position only: the start, after ; & | ( or a newline, after VAR=x or sudo, or the start of a `-c "..."`
// string. `grep "npx skills add" README.md` and commit messages are left alone.
const INSTALL_RE = new RegExp(
  String.raw`(?:^|[;&|(\n]|\s-c\s+["'])\s*(?:sudo\s+)?(?:\w+=\S*\s+)*(?:${RUNNER})?skills(?:@[\w.^~-]+)?\s+(?:add|a|install|i)(?=\s)([^;&|\n]*)`, 'g');
const VALUE_FLAGS = new Set(['--skill', '-s', '--agent', '-a', '--exclude', '--rename', '--metadata', '--subagent']);

function tokenize(text) {
  return (text.match(/"[^"]*"|'[^']*'|[^\s"')]+/g) || []).map(t => t.replace(/^(["'])(.*)\1$/, '$2'));
}

/** Returns the installs found in a shell command: [{ source, args }], where args fit `skill-gate add`. */
export function findSkillInstalls(command) {
  const installs = [];
  for (const m of String(command).matchAll(INSTALL_RE)) {
    const tokens = tokenize(m[1]);
    if (tokens.includes('--list') || tokens.includes('-l')) continue; // lists skills, installs nothing
    let source = null;
    const args = [];
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (VALUE_FLAGS.has(t)) {
        const keep = ['--skill', '-s'].includes(t) ? '--skill' : ['--agent', '-a'].includes(t) ? '--agent' : null;
        // These flags take several values: `--skill a b`. The source, when still missing, comes first.
        while (i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
          i++;
          if (keep) args.push(keep, tokens[i]);
        }
      } else if (['-g', '--global'].includes(t)) args.push('-g');
      else if (t === '--copy') args.push('--copy');
      else if (!t.startsWith('-') && !source) source = t;
    }
    // `skills install` without a package restores the lockfile of this project.
    if (source) installs.push({ source, args });
  }
  return installs;
}

const quote = t => (/^[\w@%+=:,./~-]+$/.test(t) ? t : `'${t.replace(/'/g, `'\\''`)}'`);

export function decide(input, version) {
  const installs = findSkillInstalls(input?.tool_input?.command ?? '');
  if (!installs.length) return null;
  const commands = installs.map(i => `npx -y @eliot5566/skill-gate@${version} add ${[i.source, ...i.args].map(quote).join(' ')}`);
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason:
        `skill-gate: scan skills before installing them. Run this instead; it scans, then installs when the result is clean:\n${commands.join('\n')}\n` +
        'If the verdict is WARN, show the user the findings and add --yes only after they agree. If it is BLOCK, do not install; tell the user why.'
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  try {
    const { version } = JSON.parse(fs.readFileSync(new URL('../.claude-plugin/plugin.json', import.meta.url), 'utf8'));
    const decision = decide(JSON.parse(fs.readFileSync(0, 'utf8')), version);
    if (decision) process.stdout.write(JSON.stringify(decision));
  } catch (err) {
    // Exit code 1 is a non-blocking hook error: the user sees it, and other commands keep working.
    process.stderr.write(`skill-gate hook: ${err.message}\n`);
    process.exitCode = 1;
  }
}
