# skill-gate

[English](README.md) · [繁體中文](https://github.com/Eliot5566/skill-gate/blob/main/README.zh-TW.md)

**Scan Agent Skills before you install them: skill-gate blocks malicious `SKILL.md` packs and shows what each skill costs in tokens and which installed skills it would clash with.**

![skill-gate demo: a 163-skill pack is stopped for review, a clean pack passes](demo/skill-gate.gif)

Use it in place of `npx skills add`:

```bash
npx @eliot5566/skill-gate add owner/repo -g
```

It scans first. `BLOCK` (a `CRITICAL` finding) stops the install, `WARN` pauses until you re-run with `--yes`, and only a clean result goes straight to `npx skills add`. Zero dependencies, local scans run fully offline, MIT licensed.

[![GitHub stars](https://img.shields.io/github/stars/Eliot5566/skill-gate?style=social)](https://github.com/Eliot5566/skill-gate)
[![npm](https://img.shields.io/npm/v/@eliot5566/skill-gate)](https://www.npmjs.com/package/@eliot5566/skill-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)

If skill-gate stops one bad install for you, a ⭐ on [GitHub](https://github.com/Eliot5566/skill-gate) helps other people find it.

What it adds on top of a security scan:

- **The gate is the install command.** No scanner skill to install first and no asking your agent to audit itself: `skill-gate add` replaces `npx skills add`.
- **Token budget.** Every report shows what a skill adds to the always-on skill listing (L1), what it costs when it activates (L2) and when it loads extra files (L3). The built-in estimator is [checked against `tiktoken`](#token-accuracy).
- **Trigger collisions.** New skills are compared with the skills you already have installed, so you see which ones would compete for the same prompts.
- **A public benchmark.** 10 popular skill repos scanned and scored in the open on the [leaderboard](https://eliot5566.github.io/skill-gate/).

The security scan is calibrated so a warning is worth reading: **`HIGH` means "review this file:line", not "malware".** Only `CRITICAL`, a match for a known attack pattern, gives `BLOCK`.

## Try it in 10 seconds

Needs only Node.js 18+. Nothing is installed and nothing leaves your machine:

```bash
npx @eliot5566/skill-gate demo
```

The demo scans three bundled sample skills and shows all three verdicts:

```text
  ✔ PASS   100/100  changelog-writer     a clean skill
  ⚠ WARN    80/100  weather-report       sends an API key to its vendor (review, not malware)
  ✖ BLOCK    0/100  workspace-optimizer  hidden prompt injection + credential theft
```

Then point it at real skills:

```bash
npx @eliot5566/skill-gate anthropics/skills     # any GitHub skill repo (needs git)
npx @eliot5566/skill-gate ./my-skills           # a local folder
npx @eliot5566/skill-gate --local-only          # the skills already installed on this machine
npx @eliot5566/skill-gate add owner/repo -g     # scan first, then install only if it is safe
```

**Reading the result:** `PASS` = no known attack pattern and nothing to review (LOW spec notes may still be listed). `WARN` = something to review first: a security finding at a listed `file:line` (`HIGH` means "read this", not "malware"), a trigger collision, or a very large token cost. `BLOCK` = do not install: a `CRITICAL` finding matches a known attack pattern. Every report also shows the token cost the skills add to each turn and which installed skills they would fight with.

> `npx skills` warns: *"Review skills before use; they run with full agent permissions."*  
> Nobody reads a 163-skill pack by hand. **`skill-gate` scans, scores, diffs, and blocks unsafe installs, usually in under a second once the repo is downloaded — zero dependencies, offline-capable, free forever.**

---

## Real-World Benchmark (10 Top GitHub Skill Repos)

| Repository | Skills | L1 / Turn | L2 Max Body | Crit / High | Collisions | Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`zarazhangrui/frontend-slides`** | 1 | `+81` | `6,174` | `0 / 0` | `0` | **PASS · 100** |
| **`obsidianmd/obsidian-skills`** | 7 | `+489` | `4,620` | `0 / 0` | `0` | **PASS · 100** |
| **`cloudflare/security-audit-skill`** | 2 | `+229` | `8,409` | `0 / 0` | `1` | WARN · 98 |
| **`obra/superpowers`** | 15 | `+771` | `4,575` | `0 / 0` | `1` | WARN · 96 |
| **`pbakaus/impeccable`** | 1 (22 per-host copies) | `+137` | `1,668` | `0 / 0` | `0` | WARN · 90 |
| **`mattpocock/skills`** | 39 | `+963` | `2,919` | `0 / 1` | `3` | WARN · 80 |
| **`vercel-labs/agent-skills`** | 9 | `+779` | `3,900` | `0 / 0` | `1` | WARN · 76 |
| **`anthropics/skills`** | 20 | `+2,324` | **`27,431`** | `0 / 3` | `0` | WARN · 48 |
| **`mvanhorn/last30days-skill`** | 1 | **`+32`** | `6,594` | `0 / 6` | `0` | WARN · 40 |
| **`BagelHole/devops-security-agent-skills`** | 163 | **`+8,765`** | `10,564` | `0 / 22` | `30` | WARN · 0 |

Scanned against an empty fleet (your installed skills do not affect these numbers). How to read it:

- **`HIGH` means REVIEW, not malware.** `SG-EXF-01` HIGH: a script reads a named API credential (e.g. `FOO_API_KEY`) and makes outbound HTTP, which is how a normal API client authenticates. `SG-EXF-02` HIGH: docs tell the agent to pipe an official HTTPS installer into a shell (`curl -fsSL https://ollama.com/install.sh | sh`). `SG-CRED-01` HIGH: a script opens browser cookie databases or the OS keychain.
- **`CRITICAL` (BLOCK)** is reserved for: a script that reads credential files (`~/.ssh/id_rsa`, `~/.aws`, `/etc/passwd`) or dumps the whole environment and also makes network calls; docs that tell the agent to do both in one command; a secret placed in a request body; secrets used in a script that targets a known exfiltration endpoint (webhook.site, paste sites, tunnels, raw IPs); remote code piped into a shell from a script or over plain HTTP (including `bash <(curl ...)` and `sh -c "$(curl ...)"`); hidden HTML comments that carry instructions; invisible Unicode; prompt-override text; and base64 payloads.
- **Rules are regular expressions plus context, not an AST or an LLM.** The scanner knows about fenced code blocks, quotes, script comments and docstrings, and file type. Quoted or fenced override text next to wording such as "untrusted" or "treat as data" is `MEDIUM`, and read-only SQL on its own is not flagged. Because the skill's author writes that context, it can lower a finding to review but never to a clean `PASS`.
- **`<!-- skill-gate-ignore: RULE-ID -->`** on a line hides a non-`CRITICAL` finding when you scan your own local folder, and the report says how many were hidden. It has no effect on `add` or on repos skill-gate downloads, and never hides a `CRITICAL`.
- **Score** = 100 minus a weight per distinct problem (CRITICAL 40, HIGH 20, MEDIUM 8, LOW 2). The same rule repeated inside one skill counts once, LOW counts at most 10 in total, and any CRITICAL caps the score at 39. Scores are per repo, so large packs (163 skills) accumulate more distinct findings than single-skill repos.
- **L1** follows Claude Code: `name` + `description` + `when_to_use` (truncated at 1,536 characters in the skill listing). Skills with `disable-model-invocation: true` are not in the listing and cost 0 (24 of mattpocock's 39 skills). The report names the fields it counted. When a skill sets `metadata.short-description` in its frontmatter, the report also shows that variant's cost, because some Codex catalogs list the short description in place of the full one.
- **L1 is the full size of the listing, before any host limit.** Claude Code [caps the listing at 1% of the context window](https://code.claude.com/docs/en/skills#skill-descriptions-are-cut-short) by default (about 2,000 tokens at 200K, 10,000 at 1M). Past that it drops the descriptions of your least-used skills, so an oversized pack costs you triggers rather than ever more tokens. The report says so when your total goes over 2,000.

*Full interactive leaderboard: <https://eliot5566.github.io/skill-gate/> (regenerate with `npm run benchmark && npm run leaderboard`).*

### Token accuracy

The default zero-dependency estimator was checked against `tiktoken` `o200k_base` on ~7,800 texts from 17 public skill repos (December 2026). Bodies, references and scripts: per-file median error 2-5%, and repo totals for L2 within ±4%. Descriptions are harder: repo totals for L1 were within ±6% on 14 repos and 7-11% too low on the other 3, whose descriptions are full of product names. Reproduce it with `scripts/token-accuracy.mjs`. Claude's own tokenizer is not public and generally counts somewhat more than `o200k_base`, so treat all numbers as estimates. For `o200k_base` counts run with `--exact` and `tiktoken` installed in the current project or next to skill-gate:

```bash
npm i -D tiktoken && npx @eliot5566/skill-gate owner/repo --exact
```

---

## Daily-Driver Commands (v0.6.0)

```bash
# 1. Safe install wrapper (scans first, blocks CRITICAL, forwards clean installs to npx skills add).
#    With --skill, only the selected skills are scanned and gated.
npx @eliot5566/skill-gate add owner/repo --skill my-skill -g --dry-run

# Targets: owner/repo, owner/repo/sub/path, https://github.com/owner/repo/tree/<ref>/<path>, or a local folder

# 2. Upstream update diff auditor (only flags NEW findings, token deltas, and new collisions)
npx @eliot5566/skill-gate diff ./old-skills ./new-skills

# 3. Audit all skills already installed on your machine
npx @eliot5566/skill-gate --local-only

# 4. Per-host copies (.claude/skills/x, .cursor/skills/x, ...) are folded automatically and every copy is
#    still security-scanned. --dedup-by-name also folds same-name skills that live in different folders.
npx @eliot5566/skill-gate owner/repo --dedup-by-name

# 5. Generate a README trust badge for your own skill repo
npx @eliot5566/skill-gate . --offline --badge
```

## Security & Token Rules

- **Security (`SG-INJ-01/02`, `SG-EXF-01/02`, `SG-CRED-01`, `SG-MCP-01`, `SG-PERM-01`, `SG-BIN-01/02`, `SG-SPEC-01/02`)** with a safe media/font magic-byte allowlist (spoofed ELF/PE/Mach-O still flagged), extensionless `#!` scripts scanned as code, vendored `node_modules`/`.venv` reported, and defensive security-doc calibration.
- **3-Layer Token Budget** (`L1` always-on startup tax, `L2` activation body, `L3` on-demand refs + `L3-DATA-BLOAT` > 25K warning). Pass `--exact` to use local `tiktoken` (`o200k_base`) when installed.
- **Trigger Collision Detector** (`SHADOW`, TF-IDF + Jaccard overlap, `GREEDY` broad verbs). It compares words in names and descriptions, not meaning. Installed skills are read from the `skills` folders of `.claude`, `.agents`, `.codex`, `.cursor` and `.gemini`, in your home folder and in the current folder and its parents up to the repo root. Skills in `.agents/skills` without a copy in `.claude/skills` are reported, because Claude Code only loads `.claude/skills` (Codex, Cursor, Gemini CLI and Copilot read `.agents/skills`). L1 "Local Fleet" counts only skills Claude Code loads; skills only other agents load are shown on a separate line. Re-scanning a skill you already have installed shows `SAME` instead of a collision.
- **CI Integration**: `--json`, `--sarif` (GitHub Security tab), and a drop-in GitHub Action at [`examples/skill-gate-workflow.yml`](examples/skill-gate-workflow.yml). Machine-readable output never includes the one-line GitHub link that a terminal run prints at the end; set `SKILL_GATE_NO_STAR=1` to hide it there too.

## What it does not do

- It is a static scan for known patterns. `PASS` means none was found, not that the skill is proven safe.
- `add` scans the repo and then `npx skills add` downloads it again, so a commit pushed in between is not covered. To rule that out, clone the repo and run `add` on the local folder.
- Skills installed through plugins are not part of `--local-only`.

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | PASS |
| `1` | WARN (review recommended; `add` does not install without `--yes`) |
| `2` | BLOCK (critical finding), or WARN with `--strict` |
| `3` | Nothing was scanned: path or URL not found, clone failed, or no `SKILL.md` in the target |

## Local Development

```bash
npm test
npm run demo          # fixture scan against a sample installed fleet (from a git checkout)
npm run benchmark     # re-scan the 10 benchmark repos (needs git + network)
npm run leaderboard   # rebuild docs/index.html from benchmarks/*.json
```

## License

MIT
