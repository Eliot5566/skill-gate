import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

const inputPath = process.argv[2] || path.join(root, 'benchmarks', 'skill-gate-benchmark-v02.json');
const outputPath = process.argv[3] || path.join(root, 'docs', 'index.html');

if (!fs.existsSync(inputPath)) {
  console.error(`Benchmark JSON not found: ${inputPath}`);
  process.exit(1);
}

const raw = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
const pkgVersion = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;
const rows = [...raw].sort((a, b) => (b.score - a.score) || (a.l1StartupTokens - b.l1StartupTokens));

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
const maxL1 = Math.max(...rows.map(r => r.l1StartupTokens || 0), 1);
const minL1 = Math.min(...rows.map(r => r.l1StartupTokens || 0));
const passCount = rows.filter(r => r.verdict === 'PASS').length;

const tableRowsHtml = rows.map(r => {
  const pillClass = r.verdict === 'PASS' ? 'pass' : r.verdict === 'WARN' ? 'warn' : 'block';
  const barPct = Math.max(2, Math.round(((r.l1StartupTokens || 0) / maxL1) * 100));
  const md = escapeHtml(badgeMd(r));
  return `
      <tr data-verdict="${escapeHtml(r.verdict)}" data-search="${escapeHtml(r.repo.toLowerCase())}">
        <td class="repo"><a href="https://github.com/${escapeHtml(r.repo)}" target="_blank" rel="noopener">${escapeHtml(r.repo)}</a><span class="sub">${r.skillsCount} skill(s)</span></td>
        <td><span class="pill ${pillClass}">${escapeHtml(r.verdict)} · ${r.score}</span></td>
        <td class="num">
          <div>+${Number(r.l1StartupTokens || 0).toLocaleString('en-US')}</div>
          <div class="bar"><span style="width:${barPct}%"></span></div>
        </td>
        <td class="num">${Number(r.l2MaxBody || 0).toLocaleString('en-US')}</td>
        <td class="num">${r.counts?.CRITICAL || 0} / ${r.counts?.HIGH || 0}</td>
        <td class="num">${r.collisionCount || 0}</td>
        <td class="num">${r.dataBloatCount || 0}</td>
        <td><button class="copy-btn" data-badge="${md}">Copy Badge</button></td>
      </tr>`;
}).join('\n');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>skill-gate Leaderboard — Agent Skills Trust & Token Index</title>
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
  .pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }
  .pill.pass { background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.35); }
  .pill.warn { background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid rgba(245,158,11,.35); }
  .pill.block { background: rgba(239,68,68,.16); color: #f87171; border: 1px solid rgba(239,68,68,.35); }
  .copy-btn { background: #1c2538; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; font-size: 0.78rem; cursor: pointer; }
  .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
  footer { margin-top: 28px; color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>skill-gate Trust &amp; Token Leaderboard</h1>
    <p>Static security, progressive-disclosure token cost, and trigger-collision scans on real GitHub Agent Skill repos. Run <code>npx @eliot5566/skill-gate add owner/repo</code> before every install.</p>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">Repos Benchmarked</div><div class="val">${rows.length}</div></div>
    <div class="kpi"><div class="label">Total Skills Audited</div><div class="val">${totalSkills.toLocaleString('en-US')}</div></div>
    <div class="kpi"><div class="label">PASS verdict</div><div class="val">${passCount} / ${rows.length}</div></div>
    <div class="kpi"><div class="label">L1 Startup Tax Range</div><div class="val">+${minL1} – +${maxL1.toLocaleString('en-US')}</div></div>
  </section>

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
          <th>Repository</th>
          <th>Verdict</th>
          <th class="num">L1 / Turn</th>
          <th class="num">L2 Max Body</th>
          <th class="num">Crit / High</th>
          <th class="num">Collisions</th>
          <th class="num">L3 Bloat</th>
          <th>README Badge</th>
        </tr>
      </thead>
      <tbody id="rows">
        ${tableRowsHtml}
      </tbody>
    </table>
  </div>

  <footer>Generated by <code>skill-gate v${pkgVersion}</code> (offline static ruleset). Scores reflect automated policy checks and may include conservative flags pending manual review.</footer>
</div>
<script>
  const q = document.getElementById('q');
  const vf = document.getElementById('vf');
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
