import { VERSION } from '../index.mjs';

export const HELP = `skill-gate v${VERSION} — Daily-Driver Gatekeeper for Agent Skills

Try it first (10 seconds, no network, nothing installed):
  npx @eliot5566/skill-gate demo

Usage:
  npx @eliot5566/skill-gate <local-path | owner/repo | github URL> [options]
  npx @eliot5566/skill-gate add <local-path | owner/repo> [--skill <name>] [--agent <name>] [-g] [--dry-run] [--yes] [--force]
  npx @eliot5566/skill-gate diff <before-path> <after-path> [options]
  npx @eliot5566/skill-gate measure <local-path | owner/repo> [--skill <name>] [--live [--task "<prompt>"]]
  npx @eliot5566/skill-gate --local-only [options]
  npx @eliot5566/skill-gate demo

Examples:
  npx @eliot5566/skill-gate anthropics/skills        Scan a GitHub repo (needs git)
  npx @eliot5566/skill-gate owner/repo#v1.2          Scan a tag, branch or commit
  npx @eliot5566/skill-gate ./my-skills              Scan a local folder
  npx @eliot5566/skill-gate add owner/repo -g        Scan, then install only if safe

Options:
  --local-only          Audit installed skills: the skills folders of .claude, .agents, .codex, .cursor and .gemini,
                        in your home folder and from here up to the repo root
  --fleet <dir>         Compare against a custom installed-skills directory
  --scope <all|global|project>
                        Local install paths to inspect (default: all)
  --dedup-by-name       Collapse multi-host mirror copies sharing frontmatter name
  --offline             Disable cloning remote GitHub repositories
  --exact               Use local tiktoken (o200k_base) when installed
  --json                Output machine-readable JSON
  --sarif               Output SARIF v2.1.0 for GitHub Security tab
  --badge               Output a Markdown shields.io badge for README.md
  --strict              Exit with code 2 on WARN (useful in CI)
  -s, --skill <name>    Scan, add or measure only this skill; repeat it for more (owner/repo@name also works)
  -a, --agent <name>    (add) Forward --agent to npx skills add; repeat it for more
  --copy                (add) Forward --copy to npx skills add
  --no-pin              (add) Install the newest commit instead of the one that was scanned, so that
                        \`npx skills update\` can move the skill without a new scan
  --ai-review           Also have your own Claude Code read each skill for harm that has no pattern to match. Sends the
                        skill's text to Claude and uses your quota: one request per skill. Off by default.
  --ai-max <n>          (--ai-review) Most skills to review in one run (default: 10)
  --live                (measure) Ask Claude itself: makes real requests with your Claude Code sign-in
  --task "<prompt>"     (measure --live) Also run this task with and without the skill
  --runs <n>            (measure --live) Runs of the task on each side (default: 3)
  --model <name>        (measure --live, --ai-review) Model to use
  --out <file>          (measure) Save every number as JSON, so others can check it
  -g, --global          (add) Forward -g to npx skills add
  --dry-run             (add) Scan & preview npx skills add command without executing
  -y, --yes             (add) Proceed on WARN verdict
  --force               (add) Override BLOCK verdict (not recommended)
  -v, --version         Show version
  -h, --help            Show this help message

Environment:
  SKILL_GATE_NO_STAR=1  Hide the one-line GitHub link printed after a report (it is never printed
                        with --json/--sarif/--badge, when stderr is not a terminal, or when CI is set)

Exit codes:
  0  PASS   Clean scan / no regression
  1  WARN   Review recommended (add installs only with --yes)
  2  BLOCK  Critical security issue detected (or WARN with --strict)
  3  ERROR  Nothing scanned: bad path/URL, clone failure, or no SKILL.md found`;

export const QUICK_START = `skill-gate v${VERSION}: scan Agent Skills (SKILL.md) for security risks, token cost and trigger collisions.

Not sure where to start? Try:
  npx @eliot5566/skill-gate demo                 See it catch a malicious skill (offline, 10 seconds)
  npx @eliot5566/skill-gate anthropics/skills    Scan a GitHub skill repo
  npx @eliot5566/skill-gate ./my-skills          Scan a local folder
  npx @eliot5566/skill-gate --local-only         Audit the skills already installed here
  npx @eliot5566/skill-gate --help               All commands and options`;
