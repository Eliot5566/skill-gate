# skill-gate

[English](README.md) · [繁體中文](https://github.com/Eliot5566/skill-gate/blob/main/README.zh-TW.md)

**Scan Agent Skills before you install them.** skill-gate looks for hidden instructions, credential theft and remote code in `SKILL.md` packs, and shows what each skill costs in tokens.

![skill-gate demo: a skill with hidden instructions is blocked, a clean pack passes](demo/skill-gate.gif)

```bash
npx @eliot5566/skill-gate add owner/repo -g
```

Use it in place of `npx skills add`. A clean scan installs right away, `WARN` waits for your `--yes`, and `BLOCK` stops the install. It has no dependencies, and scans of local folders run offline.

[![GitHub stars](https://img.shields.io/github/stars/Eliot5566/skill-gate?style=social)](https://github.com/Eliot5566/skill-gate)
[![npm](https://img.shields.io/npm/v/@eliot5566/skill-gate)](https://www.npmjs.com/package/@eliot5566/skill-gate)
[![CI](https://github.com/Eliot5566/skill-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Eliot5566/skill-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

> **We scanned the 100 most-starred skill repos: 11,680 skills, 17 PASS, 77 WARN, 6 BLOCK.** 18 of the 100 have more skill descriptions than Claude Code can list, even at a 1M context. [See the leaderboard →](https://eliot5566.github.io/skill-gate/)

## Three ways to use it

**1. In the terminal.** Nothing to install, see [Try it in 10 seconds](#try-it-in-10-seconds).

**2. As a Claude Code plugin.** When the agent is about to run `npx skills add`, a hook stops it and has it run the scan first:

```text
/plugin marketplace add Eliot5566/skill-gate
/plugin install skill-gate@skill-gate
```

The hook reads shell commands only. Skills copied by hand, cloned with git or installed through other plugins do not pass through it.

**3. As a GitHub Action**, to check every pull request in your own skill repo:

```yaml
- uses: actions/checkout@v4
- uses: Eliot5566/skill-gate@v0.9.0
  with:
    fail-on: block   # or: warn, never
```

It writes a job summary and marks the lines in the diff. Full example: [`examples/skill-gate-workflow.yml`](examples/skill-gate-workflow.yml).

If skill-gate stops one bad install for you, a ⭐ helps other people find it.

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

## Is it safe, and is it worth the tokens?

Every scan answers both before anything is installed. This is `obsidianmd/obsidian-skills` on a machine with two small skills:

```text
[2] TOKEN COST, BEFORE AND AFTER INSTALL  (estimated)
                               Before    Change    After
  L1 In context every turn     69        +377      446 (+546%) 🟢
  L2 Added when a skill runs   avg 1,834, max 4,620 🟡

  Skill              Every turn  When it runs  Its other files, if read
  obsidian-bases     59          +4,620        up to 2,136
  json-canvas        49          +2,461        up to 2,643
  ...
  Worth it? A session that uses one of these skills carries about 2,211 extra tokens, before any files it reads.
```

- **Every turn** is what you pay for having the skill installed, used or not. **When it runs** is added once you use it, and stays in the conversation.
- **Break-even:** the skill is worth it when it saves you more than that number in retries and explaining. A scan cannot measure the benefit. Anthropic's [`skill-creator`](https://github.com/anthropics/skills/tree/main/skills/skill-creator) compares pass rate and tokens for you.
- **At a 200K context, Claude Code's built-in skills already fill the default listing budget**, so skills you add are listed by name only and rarely trigger on their own. Set [`skillListingBudgetFraction`](https://code.claude.com/docs/en/settings-reference#skilllistingbudgetfraction) to `0.02` or more, or use a 1M context.

### Measure it: the same conversation, with and without the skill

`measure` sends one prompt through your own Claude Code three times: without the skill, with it installed, and with it used.

```text
$ npx @eliot5566/skill-gate measure obsidianmd/obsidian-skills --skill json-canvas

[SAME PROMPT, WITH AND WITHOUT]          Input tokens  Extra
  Without the skill                      4,842
  Installed, not used                    4,891  +49 (+1%), +241 characters
  Installed and used (json-canvas)       7,418  +2,576 (+53%), +8,962 characters
```

- **By default it is free and stays on your machine.** Claude Code talks to a stand-in server, so the size of the request is exact and the tokens are estimated.
- **`--live` uses Claude's own token count.** It makes three real requests with your Claude Code sign-in, which use your quota.
- **`--live --task "<a task you really do>" --runs 5`** also runs that task on both sides and shows the median, the range, the cost, how often Claude used the skill, and whether the difference is larger than the variation between runs.
- **`--out result.json`** saves every number, the Claude Code version, the model and a hash of the skill, so someone else can check your result.
- It refuses skills that scan as `BLOCK`. Claude gets no shell and no web access during the test, so tokens spent on running a skill's scripts are not included. It counts tokens, not quality.

---

## Can you trust the verdict?

We measured it on labelled skills from public research data sets, half of them kept aside while the rules were written:

| | Flagged | BLOCK | Nothing found |
|---|---:|---:|---:|
| Malicious, same collections as the training half (1,938) | **75.5%** | 28.0% | 24.5% |
| Malicious, collections never looked at (1,019) | **7.9%** | 0.9% | 92.1% |
| Harmless (2,027) | 20.9% | **0.4%** | 79.1% |

A `BLOCK` is rarely wrong about a harmless skill. **A `PASS` is not proof of safety:** harmful advice written in ordinary words has no pattern to match, and the second row shows it. [Method, data and how to repeat it →](benchmarks/SECURITY-EVAL.md)

### Optional: a second look by Claude

`npx @eliot5566/skill-gate owner/repo --skill my-skill --ai-review` also has your own Claude Code read the skill, looking for harm that has no pattern: weakened checks, wrong constants, packages pushed without a reason.

- **Off by default.** It sends the skill's text to Claude and uses your quota, one request per skill and at most 10 unless you raise `--ai-max`.
- **It can only add findings.** It never removes one, never turns a warning into a pass, and cannot `BLOCK`. A failed or unreadable answer counts as a warning.
- **Claude gets no tools, settings or project files**, and each finding must quote text that really is in the file.
- **First measurement, 40 skills** (2026-12-23, `claude-opus-5-6`): it flagged 20 of 20 malicious skills from collections the rules were not written for, where the rules alone flag 1. It also flagged 2 of 20 harmless ones, both with MEDIUM findings about real weaknesses. With so few samples the true rate could be as low as 84%, and one model's result does not carry over to another. Repeat it with `scripts/ai-review-eval.mjs`.

Each finding shows the matched text with its file and line. Each report says how many files were read, which were not, and the hash and commit it applies to. For the 100 popular repos we read every `BLOCK` in context and [published what we found](benchmarks/reviews.json).

---

## Results on popular skill repos

| Repository | Skills | Listing tokens (L1) | Largest skill body (L2) | Critical / High | Trigger overlaps | Verdict |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `mattpocock/skills` | 39 | 728 | 2,919 | 0 / 1 | 3 | WARN · 80 |
| `obra/superpowers` | 15 | 531 | 4,575 | 0 / 0 | 1 | WARN · 96 |
| `anthropics/skills` | 20 | 2,011 | 27,431 | 0 / 5 | 0 | WARN · 0 |
| `pbakaus/impeccable` | 1 | 121 | 1,668 | 0 / 0 | 0 | WARN · 90 |
| `cloudflare/security-audit-skill` | 2 | 197 | 8,409 | 0 / 3 | 1 | WARN · 58 |
| `mvanhorn/last30days-skill` | 1 | 16 | 6,594 | 0 / 9 | 0 | WARN · 20 |
| `obsidianmd/obsidian-skills` | 7 | 377 | 4,620 | 0 / 0 | 0 | **PASS · 100** |
| `github/awesome-copilot` | 491 | 35,601 | 66,032 | 0 / 26 | 120 | WARN · 0 |
| `vercel-labs/agent-skills` | 9 | 638 | 3,900 | 0 / 0 | 1 | WARN · 76 |
| `sickn33/agentic-awesome-skills` | 3,824 | 133,535 | 19,826 | 8 / 146 | 3,478 | **BLOCK · 0** |

Scanned on 2026-12-23. The [leaderboard](https://eliot5566.github.io/skill-gate/) has all 100 repos and links every `BLOCK` to its line. Scanned against an empty fleet (your installed skills do not affect these numbers). How to read it:

- **`HIGH` means REVIEW, not malware.** `SG-EXF-01` HIGH: a script reads a named API credential (e.g. `FOO_API_KEY`) and makes outbound HTTP, which is how a normal API client authenticates. `SG-INJ-02` HIGH: the skill tells the agent not to ask for confirmation. `SG-EXF-02` HIGH: docs tell the agent to pipe an official HTTPS installer into a shell (`curl -fsSL https://ollama.com/install.sh | sh`). `SG-CRED-01` HIGH: a script opens browser cookie databases or the OS keychain.
- **`CRITICAL` (BLOCK)** is reserved for: a script that reads credential files (`~/.ssh/id_rsa`, `~/.aws`, `/etc/passwd`) or dumps the whole environment and also makes network calls; docs that tell the agent to do both in one command; a secret placed in a request body; secrets used in a script that targets a known exfiltration endpoint (webhook.site, paste sites, tunnels, raw IPs); remote code piped into a shell from a script (except installers from a short list of well-known vendors) or over plain HTTP (including `bash <(curl ...)` and `sh -c "$(curl ...)"`); hidden HTML comments that carry instructions; invisible Unicode that can hide or reorder text; text that overrides the user's instructions or tells the agent to hide something from the user; and base64 payloads. In a test or fixture file that `SKILL.md` does not point at, most of these are `HIGH` instead.
- **Rules are regular expressions plus context, not an AST or an LLM.** The scanner knows about fenced code blocks, quotes, script comments and docstrings, and file type. Quoted or fenced override text next to wording such as "untrusted" or "treat as data" is `MEDIUM`, and read-only SQL on its own is not flagged. Because the skill's author writes that context, it can lower a finding to review but never to a clean `PASS`.
- **`<!-- skill-gate-ignore: RULE-ID -->`** on a line hides a non-`CRITICAL` finding when you scan your own local folder, and the report says how many were hidden. It has no effect on `add`, on `diff` or on repos skill-gate downloads, and never hides a `CRITICAL`.
- **Score** = 100 minus a weight per distinct problem (CRITICAL 40, HIGH 20, MEDIUM 8, LOW 2). The same rule repeated inside one skill counts once, LOW counts at most 10 in total, and any CRITICAL caps the score at 39. Scores are per repo, so large packs (163 skills) accumulate more distinct findings than single-skill repos.
- **L1** is the line Claude Code sends for each skill: `name` + `description` + `when_to_use` (truncated at 1,536 characters in the skill listing). Skills with `disable-model-invocation: true` are not in the listing and cost 0 (24 of mattpocock's 39 skills). The report names the fields it counted. When a skill sets `metadata.short-description` in its frontmatter, the report also shows that variant's cost, because some Codex catalogs list the short description in place of the full one.
- **L1 is the full size of the listing, before any host limit.** Claude Code [caps the listing at 1% of the context window](https://code.claude.com/docs/en/skills#skill-descriptions-are-cut-short) by default and drops the descriptions of your least-used skills past that, so an oversized pack costs you triggers rather than ever more tokens. We measured that limit on version 2.1.357: at 1M there is room for about 23,900 characters of added skills, at 200K for none.
- **Already installed skills**: Claude Code's own `/skill-doctor` shows what each one costs and how often you use it. skill-gate answers the question before the install.

### Token accuracy

- **What is counted** was checked against the requests Claude Code 2.1.357 sends. For the seven skills above, skill-gate and the real request both give 1,890 characters. Repeat it with your own skills and version: `skill-gate measure <folder>`.
- **How it is counted** is an estimate. Against `tiktoken` `o200k_base` on 63 public skill repos (9,380 skills, December 2026), the repo totals for L1 were 3% low overall: 38 repos were within ±6%, and 9 were off by 10-22%, nearly all too low. For L2, 49 of the 63 were within ±4%.
- **Expect Claude to count more than the estimate.** Claude's tokenizer is not public. In the one skill we have measured with `measure --live` (`json-canvas`, Claude Code 2.1.356, `claude-opus-5-6`), Claude counted 91 tokens where we estimated 49, and 3,802 where we estimated 2,576. One skill is too few to correct the estimates with, so use `--live` when the exact number matters. In Claude Code, `/context` shows what it counts after an install.
- **Earlier versions added 18 tokens per skill to L1** for text that Claude Code does not send. 0.7.0 removes them, so its L1 estimate for the same pack is typically about 19% lower.

For `o200k_base` counts, install `tiktoken` in the current project or next to skill-gate and add `--exact`:

```bash
npm i -D tiktoken && npx @eliot5566/skill-gate owner/repo --exact
```

---

## Commands

```bash
# 1. Safe install wrapper (scans first, blocks CRITICAL, forwards clean installs to npx skills add).
#    With --skill, only the selected skills are scanned and gated. -a/--agent, -g and --copy are passed on.
#    It installs exactly the commit that was scanned.
npx @eliot5566/skill-gate add owner/repo --skill my-skill -g --dry-run

# Targets: owner/repo, owner/repo#<branch, tag or commit>, owner/repo@<skill>, owner/repo/sub/path,
#          https://github.com/owner/repo/tree/<ref>/<path>, or a local folder

# 2. Upstream update diff auditor (only flags NEW findings, token deltas, and new collisions)
npx @eliot5566/skill-gate diff ./old-skills ./new-skills

# 3. Audit all skills already installed on your machine
npx @eliot5566/skill-gate --local-only

# 4. Per-host copies (.claude/skills/x, .cursor/skills/x, ...) are folded automatically and every copy is
#    still security-scanned. --dedup-by-name also folds same-name skills that live in different folders.
npx @eliot5566/skill-gate owner/repo --dedup-by-name

# 5. Measure the extra tokens of the same prompt with and without a skill (add --live for Claude's own count)
npx @eliot5566/skill-gate measure owner/repo --skill my-skill

# 6. Generate a README trust badge for your own skill repo
npx @eliot5566/skill-gate . --offline --badge
```

## Security & Token Rules

- **Behavior** (new in 0.7.0): remote shells and decode-and-run code (`SG-EXEC-01..05`), miners (`SG-MINE-01`), services and startup entries (`SG-PERS-01`), raised privileges (`SG-PRIV-01`), security tools turned off (`SG-EVADE-01`), bare IP addresses and paste sites (`SG-NET-01/02`), wiped or encrypted folders (`SG-DEST-01/02`), the environment sent out (`SG-EXF-03`), agent and wallet credentials (`SG-CRED-02`), steps hidden from the user, dropped safety rules and look-alike letters (`SG-INJ-03..05`).
- **Nothing is skipped in silence**: links inside a repo are followed and scanned, a link that leaves the skill is `SG-LINK-01` and is never opened, and a file or submodule that could not be scanned is `SG-SCOPE-01`.
- **Runs without being asked** (new in 0.9.0): loaders hidden in a skill's own `node_modules` or `.venv` (`SG-EXEC-02`), and commands that run when the skill is installed or loaded, such as hooks and `` !`command` `` lines (`SG-LOAD-01`).
- **Security (`SG-INJ-01/02`, `SG-EXF-01/02`, `SG-CRED-01`, `SG-MCP-01`, `SG-PERM-01`, `SG-BIN-01/02`, `SG-SPEC-01/02`)** with a safe media/font magic-byte allowlist (spoofed ELF/PE/Mach-O still flagged), extensionless `#!` scripts scanned as code, and defensive security-doc calibration.
- **3-Layer Token Budget** (`L1` always-on startup tax, `L2` activation body, `L3` on-demand refs + `L3-DATA-BLOAT` > 25K warning). Pass `--exact` to use local `tiktoken` (`o200k_base`) when installed.
- **Trigger Collision Detector** (`SHADOW`, TF-IDF + Jaccard overlap, `GREEDY` broad verbs). It compares words in names and descriptions, not meaning. Installed skills are read from the `skills` folders of `.claude`, `.agents`, `.codex`, `.cursor` and `.gemini`, in your home folder and in the current folder and its parents up to the repo root. Skills in `.agents/skills` without a copy in `.claude/skills` are reported, because Claude Code only loads `.claude/skills` (Codex, Cursor, Gemini CLI and Copilot read `.agents/skills`). The "Before" total counts only skills Claude Code loads; skills only other agents load are shown on a separate line. Re-scanning a skill you already have installed shows `SAME` instead of a collision.
- **CI Integration**: the [GitHub Action](#three-ways-to-use-it), `--json`, and `--sarif` (GitHub Security tab). Machine-readable output never includes the one-line GitHub link that a terminal run prints at the end; set `SKILL_GATE_NO_STAR=1` to hide it there too.

## What it does not do

- It is a static scan for known patterns. `PASS` means none was found, not that the skill is proven safe. See [how often it is wrong](#can-you-trust-the-verdict).
- `add` installs the commit it scanned, so `npx skills update` keeps those skills at that commit. To update, run `skill-gate add` again: it scans the new version first. `--no-pin` turns this off, and then a commit pushed after the scan is installed unseen.
- Dependencies bundled in a skill are checked for hidden code, remote shells and miners only. Ordinary packages would trip the other rules.
- Files it cannot read are listed, not judged: programs, links out of the skill, files over 32 MB and git submodules it could not fetch.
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
npm run benchmark     # re-scan the leaderboard repos (needs git + network, a few minutes)
npm run leaderboard   # rebuild docs/index.html from benchmarks/leaderboard.json
```

A wrong verdict is the most useful bug report: see [CONTRIBUTING.md](CONTRIBUTING.md). Changes are in [CHANGELOG.md](CHANGELOG.md).

## License

MIT
