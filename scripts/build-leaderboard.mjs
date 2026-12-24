import { CLAUDE_LISTING } from '../src/tokens.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

const inputPath = process.argv[2] || path.join(root, 'benchmarks', 'leaderboard.json');
const outputPath = process.argv[3] || path.join(root, 'docs', 'index.html');

if (!fs.existsSync(inputPath)) {
  console.error(`Benchmark JSON not found: ${inputPath}`);
  process.exit(1);
}

const raw = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
const rows = [...raw.rows].sort((a, b) => b.stars - a.stars);

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function badgeMd(r) {
  const color = r.verdict === 'BLOCK' ? 'critical' : r.verdict === 'WARN' ? 'yellow' : 'brightgreen';
  const msg = encodeURIComponent(`${r.score}/100 ${r.verdict}`).replace(/-/g, '--');
  return `[![skill-gate](https://img.shields.io/badge/skill--gate-${msg}-${color})](https://github.com/Eliot5566/skill-gate)`;
}

const totalSkills = rows.reduce((s, r) => s + (r.skillsCount || 0), 0);
const count = v => rows.filter(r => r.verdict === v).length;
const sorted = rows.map(r => r.l1StartupTokens).sort((a, b) => a - b);
const mid = sorted.length / 2;
const medianL1 = Math.round((sorted[Math.ceil(mid) - 1] + sorted[Math.floor(mid)]) / 2);
// Characters left for added skills in Claude Code's listing at a 1M context.
const listingRoom = CLAUDE_LISTING.budgetChars['1M'] - CLAUDE_LISTING.builtInChars;
const overBudget = rows.filter(r => r.listingChars > listingRoom).length;
const stars = n => (n >= 1000 ? `${Math.round(n / 1000)}k` : String(n));
const description = `${rows.length} most-starred Agent Skill repos, scanned for hidden instructions, credential theft, remote code and token cost: ${count('PASS')} PASS, ${count('WARN')} WARN, ${count('BLOCK')} BLOCK.`;
// Notes from reading each BLOCK in context. They hold for one commit: after a rescan of newer code the note is dropped.
const { reviews } = JSON.parse(fs.readFileSync(path.join(root, 'benchmarks', 'reviews.json'), 'utf8'));
const REVIEW_LABEL = { teaching: 'Teaching material', 'false-alarm': 'False alarm', 'manual-review': 'Needs manual review' };
const reviewHtml = r => {
  if (r.verdict !== 'BLOCK') return '';
  const v = reviews[r.repo];
  return v?.commit === r.commit
    ? `<p class="review"><b>Read in context: ${REVIEW_LABEL[v.result]}.</b> ${escapeHtml(v.note)}</p>`
    : '<p class="review"><b>Not read in context yet.</b> Open the lines above before you judge.</p>';
};
const criticalHtml = r => (r.critical?.length
  ? `<ul class="why">${r.critical.slice(0, 3).map(f => `<li><a href="https://github.com/${escapeHtml(r.repo)}/blob/${r.commit}/${escapeHtml(f.path.split('/').map(encodeURIComponent).join('/'))}${f.line ? `#L${f.line}` : ''}" target="_blank" rel="noopener">${escapeHtml(f.path.split('/').pop())}:${f.line}</a> ${escapeHtml(f.message)}</li>`).join('')}</ul>`
  : '');

const tableRowsHtml = rows.map(r => {
  const pillClass = r.verdict === 'PASS' ? 'pass' : r.verdict === 'WARN' ? 'warn' : 'block';
  const barPct = Math.min(100, Math.max(2, Math.round(((r.listingChars || 0) / listingRoom) * 100))); // full bar = all the room for added skills at 1M
  const md = escapeHtml(badgeMd(r));
  return `
      <tr data-verdict="${escapeHtml(r.verdict)}" data-search="${escapeHtml(r.repo.toLowerCase())}" id="${escapeHtml(r.repo)}">
        <td class="repo"><a href="https://github.com/${escapeHtml(r.repo)}" target="_blank" rel="noopener">${escapeHtml(r.repo)}</a><span class="sub">★ ${stars(r.stars)} · ${r.skillsCount.toLocaleString('en-US')} skill${r.skillsCount === 1 ? '' : 's'}</span>${criticalHtml(r)}${reviewHtml(r)}</td>
        <td data-v="${r.score}"><span class="pill ${pillClass}">${escapeHtml(r.verdict)} · ${r.score}</span></td>
        <td class="num" data-v="${r.l1StartupTokens}">
          <div>+${Number(r.l1StartupTokens || 0).toLocaleString('en-US')}</div>
          <div class="bar"><span style="width:${barPct}%"></span></div>
        </td>
        <td class="num" data-v="${r.l2MaxBody}">${Number(r.l2MaxBody || 0).toLocaleString('en-US')}</td>
        <td class="num" data-v="${(r.counts?.CRITICAL || 0) * 1e4 + (r.counts?.HIGH || 0)}">${r.counts?.CRITICAL || 0} / ${r.counts?.HIGH || 0}</td>
        <td class="num" data-v="${r.collisionCount || 0}">${(r.collisionCount || 0).toLocaleString('en-US')}</td>
        <td><button class="copy-btn" data-badge="${md}">Copy Badge</button></td>
      </tr>`;
}).join('\n');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Are the top 100 Agent Skill repos safe to install? skill-gate leaderboard</title>
<meta name="description" content="${escapeHtml(description)}" />
<link rel="canonical" href="https://eliot5566.github.io/skill-gate/" />
<meta property="og:type" content="website" />
<meta property="og:url" content="https://eliot5566.github.io/skill-gate/" />
<meta property="og:title" content="Are the top 100 Agent Skill repos safe to install?" />
<meta property="og:description" content="${escapeHtml(description)}" />
<meta property="og:image" content="https://eliot5566.github.io/skill-gate/og.png" />
<meta name="twitter:card" content="summary_large_image" />
<style>
  :root {
    --bg: #0b0f17;
    --card: #121826;
    --border: #243047;
    --text: #e6edf7;
    --muted: #93a4bd;
    --green: #22c55e;
    --yellow: #f59e0b;
    --red: #ef4444;
    --accent: #38bdf8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 36px 20px 64px; }
  header h1 { font-size: clamp(1.7rem, 3.2vw, 2.4rem); margin: 0 0 8px; letter-spacing: -0.02em; }
  header p { margin: 0; color: var(--muted); max-width: 720px; }
  code { background: #1c2538; color: #7dd3fc; padding: 2px 7px; border-radius: 6px; font-size: 0.9em; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 24px 0; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
  .kpi .label { color: var(--muted); font-size: 0.8rem; }
  .kpi .val { font-size: 1.5rem; font-weight: 700; margin-top: 4px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 0; }
  input[type="search"], select { background: var(--card); border: 1px solid var(--border); color: var(--text); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; }
  input[type="search"] { flex: 1; min-width: 220px; }
  .table-wrap { overflow-x: auto; background: var(--card); border: 1px solid var(--border); border-radius: 12px; }
  table { width: 100%; border-collapse: collapse; min-width: 780px; }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
  th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; background: #0f1522; }
  tr:last-child td { border-bottom: 0; }
  .repo a { color: var(--accent); text-decoration: none; font-weight: 600; }
  .repo a:hover { text-decoration: underline; }
  .repo .sub { display: block; font-size: 0.76rem; color: var(--muted); }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .bar { height: 5px; background: #1e293b; border-radius: 99px; margin-top: 5px; overflow: hidden; }
  .bar span { display: block; height: 100%; background: linear-gradient(90deg, #38bdf8, #f59e0b); }
  .pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; white-space: nowrap; }
  .pill.pass { background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.35); }
  .pill.warn { background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid rgba(245,158,11,.35); }
  .pill.block { background: rgba(239,68,68,.16); color: #f87171; border: 1px solid rgba(239,68,68,.35); }
  .copy-btn { background: #1c2538; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; font-size: 0.78rem; cursor: pointer; }
  .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
  .why { margin: 8px 0 0; padding-left: 16px; max-width: 440px; font-size: 0.78rem; color: var(--muted); }
  .review { margin: 8px 0 0; max-width: 440px; font-size: 0.78rem; }
  .repo .why a { font-weight: 400; overflow-wrap: anywhere; }
  th button { all: unset; cursor: pointer; }
  th button:hover, th button:focus-visible { color: var(--accent); text-decoration: underline; }
  tr:target { background: #1c2538; }
  .links a, footer a, .note a { color: var(--accent); }
  .links { display: flex; flex-wrap: wrap; gap: 6px 18px; margin-top: 12px; font-size: 0.9rem; }
  .note { color: var(--muted); font-size: 0.88rem; max-width: 760px; }
  footer { margin-top: 28px; color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Are the top ${rows.length} Agent Skill repos safe to install?</h1>
    <p>The most-starred GitHub repos that ship a <code>SKILL.md</code>, scanned on ${raw.scannedAt} by <a href="https://github.com/Eliot5566/skill-gate" style="color:var(--accent)">skill-gate</a>. Check any other repo before you install it: <code>npx @eliot5566/skill-gate owner/repo</code></p>
    <div class="links"><a href="https://github.com/Eliot5566/skill-gate">GitHub</a><a href="https://www.npmjs.com/package/@eliot5566/skill-gate">npm</a><a href="https://github.com/Eliot5566/skill-gate/issues/new/choose">Report a wrong verdict</a></div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">PASS / WARN / BLOCK</div><div class="val">${count('PASS')} / ${count('WARN')} / ${count('BLOCK')}</div></div>
    <div class="kpi"><div class="label">Skills scanned</div><div class="val">${totalSkills.toLocaleString('en-US')}</div></div>
    <div class="kpi"><div class="label">Median listing size</div><div class="val">${medianL1.toLocaleString('en-US')} tokens</div></div>
    <div class="kpi"><div class="label">Too big for Claude Code's skill listing, even at 1M context</div><div class="val">${overBudget} of ${rows.length}</div></div>
  </section>

  <p class="note"><b>WARN means "read these lines first", not "malware".</b> BLOCK means a line matches a known attack pattern. Security-training packs that ship real payloads end up there too, so we read every BLOCK in context and say what we found. A static scan cannot prove that a repo is safe or malicious.</p>
  <p class="note"><b>How often is it wrong?</b> On labelled skills kept aside while the rules were written, it flags 75% of malicious ones and says BLOCK for 0.4% of harmless ones. On collections of attacks it had never seen, it flags only 8%. <a href="https://github.com/Eliot5566/skill-gate/blob/main/benchmarks/SECURITY-EVAL.md">Method and data</a>.</p>

  <div class="controls">
    <input id="q" type="search" placeholder="Filter repositories (e.g. obsidian, anthropics, security)..." />
    <select id="vf">
      <option value="ALL">All Verdicts</option>
      <option value="PASS">PASS</option>
      <option value="WARN">WARN</option>
      <option value="BLOCK">BLOCK</option>
    </select>
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th><button data-col="-1">Repository (by stars)</button></th>
          <th><button data-col="1">Verdict · score</button></th>
          <th class="num"><button data-col="2">Listing tokens</button></th>
          <th class="num"><button data-col="3">Largest skill body</button></th>
          <th class="num"><button data-col="4">Critical / High</button></th>
          <th class="num"><button data-col="5">Trigger overlaps</button></th>
          <th>README badge</th>
        </tr>
      </thead>
      <tbody id="rows">
        ${tableRowsHtml}
      </tbody>
    </table>
  </div>

  <footer>Scanned with <code>skill-gate v${raw.version}</code>. Tokens are estimates. Listing tokens are the full size of all skill descriptions in the repo, before any host limit; you can install skills one at a time. The listing limit was measured on Claude Code ${CLAUDE_LISTING.measuredWith}. Every verdict is for the commit that was current on the scan date.</footer>
</div>
<script>
  const q = document.getElementById('q');
  const vf = document.getElementById('vf');
  const body = document.getElementById('rows');
  const original = [...body.rows];
  let sortState = { col: -1, dir: 1 };
  document.querySelectorAll('th button').forEach(b => b.addEventListener('click', () => {
    const col = Number(b.dataset.col);
    sortState = { col, dir: sortState.col === col ? -sortState.dir : -1 };
    const value = tr => (col < 0 ? -original.indexOf(tr) : Number(tr.cells[col].dataset.v));
    body.append(...[...original].sort((x, y) => (value(x) - value(y)) * sortState.dir));
  }));
  q.value = new URLSearchParams(location.search).get('q') || '';
  const trs = [...document.querySelectorAll('#rows tr')];
  function applyFilter() {
    const term = q.value.trim().toLowerCase();
    const v = vf.value;
    for (const tr of trs) {
      const okQ = !term || tr.dataset.search.includes(term);
      const okV = v === 'ALL' || tr.dataset.verdict === v;
      tr.style.display = okQ && okV ? '' : 'none';
    }
  }
  q.addEventListener('input', applyFilter);
  vf.addEventListener('change', applyFilter);
  applyFilter();
  document.addEventListener('click', (e) => {
    const btn = e.target.closest('.copy-btn');
    if (!btn) return;
    navigator.clipboard?.writeText(btn.dataset.badge).catch(() => {});
    const old = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => (btn.textContent = old), 1200);
  });
</script>
</body>
</html>`;

fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, html, 'utf8');
console.log(`Generated leaderboard: ${outputPath} (${rows.length} repos, ${html.length} bytes)`);
