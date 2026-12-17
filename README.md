# skill-gate

**VirusTotal + Lighthouse for Agent Skills — now your daily-driver install gatekeeper.**

Stop running `npx skills add` blind. Replace it with:

```bash
npx @eliot5566/skill-gate add owner/repo -g
```

![skill-gate demo: a 163-skill pack is blocked, a clean pack passes](demo/skill-gate.gif)

> `npx skills` warns: *"Review skills before use; they run with full agent permissions."*  
> Nobody reads 163 Markdown files and 40 Python scripts by hand. **`skill-gate` scans, scores, diffs, and blocks unsafe installs in milliseconds — zero dependencies, offline-capable, free forever.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)

---

## Real-World Benchmark (10 Top GitHub Skill Repos)

| Repository | Skills | L1 / Turn | L2 Max Body | Crit / High | Collisions | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`obsidianmd/obsidian-skills`** | 7 | `+621` | `4,734` | `0 / 0` | `0` | **PASS · 100** |
| **`zarazhangrui/frontend-slides`** | 1 | `+104` | `7,290` | `0 / 0` | `0` | **PASS · 98** |
| **`cloudflare/security-audit-skill`** | 2 | `+288` | `10,345` | `0 / 0` | `1` | WARN · 90 |
| **`mattpocock/skills`** | 39 | `+2,370` | `3,279` | `0 / 1` | `3` | WARN · 80 |
| **`vercel-labs/agent-skills`** | 9 | `+849` | `4,387` | `0 / 0` | `1` | WARN · 72 |
| **`anthropics/skills`** | 20 | `+2,931` | **`29,947`** | `0 / 1` | `0` | WARN · 36 |
| **`mvanhorn/last30days-skill`** | 1 | **`+37`** | `7,952` | `0 / 6` | `0` | WARN · 0 |
| **`BagelHole/devops-security-agent-skills`** | 163 | **`+11,461`** | `11,120` | `17 / 7` | `30` | BLOCK · 0 |

`HIGH` on `SG-EXF-01` means **REVIEW**: a script reads a named API credential (for example `FOO_API_KEY`) and makes outbound HTTP, which is how a normal API client authenticates. `CRITICAL` is reserved for credential files (`~/.ssh`, `~/.aws`, `/etc/passwd`), full environment dumps, secrets placed in a request body, and known exfiltration endpoints (webhook.site, paste sites, tunnels, raw IPs).

*Full interactive leaderboard: <https://eliot5566.github.io/skill-gate/> (regenerate with `npm run benchmark && npm run leaderboard`).*

---

## Daily-Driver Commands (v0.3.0)

```bash
# 1. Safe install wrapper (scans first, blocks CRITICAL, forwards clean installs to npx skills add)
npx @eliot5566/skill-gate add owner/repo --skill my-skill -g --dry-run

# 2. Upstream update diff auditor (only flags NEW findings, token deltas, and new collisions)
npx @eliot5566/skill-gate diff ./old-skills ./new-skills

# 3. Audit all skills already installed on your machine
npx @eliot5566/skill-gate --local-only

# 4. Fold multi-host mirrored copies sharing the same frontmatter name
npx @eliot5566/skill-gate owner/repo --dedup-by-name

# 5. Generate a README trust badge for your own skill repo
npx @eliot5566/skill-gate . --offline --badge
```

## Security & Token Rules

- **Security (`SG-INJ-01/02`, `SG-EXF-01/02`, `SG-MCP-01`, `SG-PERM-01`, `SG-BIN-01`, `SG-SPEC-01/02`)** with safe media/font magic-byte allowlist (still blocks spoofed ELF/PE/Mach-O/shebang!) and defensive security-doc calibration.
- **3-Layer Token Budget** (`L1` always-on startup tax, `L2` activation body, `L3` on-demand refs + `L3-DATA-BLOAT` > 25K warning). Pass `--exact` to use local `tiktoken` (`o200k_base`) when installed.
- **Trigger Collision Detector** (`SHADOW`, TF-IDF + Jaccard overlap, `GREEDY` broad verbs, and `.agents/skills` vs `.claude/skills` symlink visibility).
- **CI Integration**: `--json`, `--sarif` (GitHub Security tab), and a drop-in GitHub Action at [`examples/skill-gate-workflow.yml`](examples/skill-gate-workflow.yml).

## Local Development

```bash
npm test
npm run demo
npm run benchmark     # re-scan the 10 benchmark repos (needs git + network)
npm run leaderboard   # rebuild docs/index.html from benchmarks/*.json
```

## License

MIT
