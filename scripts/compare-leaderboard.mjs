#!/usr/bin/env node
// Markdown list of verdict changes between two leaderboard files. New BLOCK verdicts come first: check them by hand.
import fs from 'node:fs';

const [before, after] = process.argv.slice(2).map(f => JSON.parse(fs.readFileSync(f, 'utf8')).rows);
const old = new Map(before.map(r => [r.repo, r]));
const now = new Set(after.map(r => r.repo));
const changed = after.filter(r => old.get(r.repo)?.verdict !== r.verdict);
const where = r => (r.critical || []).map(f => `${f.rule} at \`${f.path}:${f.line}\``).join(', ');
const line = r => `- **${r.repo}**: ${old.get(r.repo)?.verdict ?? 'new'} → ${r.verdict} (${r.score})${where(r) ? `: ${where(r)}` : ''}`;
const blocked = changed.filter(r => r.verdict === 'BLOCK');
const rest = changed.filter(r => r.verdict !== 'BLOCK');
const dropped = before.filter(r => !now.has(r.repo));

console.log([
  '### New BLOCK verdicts: read each line before merging', '', ...(blocked.length ? blocked.map(line) : ['None.']), '',
  '### Other changes', '', ...(rest.length ? rest.map(line) : ['None.']),
  ...(dropped.length ? ['', `No longer in the list: ${dropped.map(r => r.repo).join(', ')}`] : [])
].join('\n'));
