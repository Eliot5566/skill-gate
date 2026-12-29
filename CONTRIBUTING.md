# Contributing

The most useful contribution is a wrong verdict. If skill-gate flags something harmless, or misses something harmful, [open an issue](https://github.com/Eliot5566/skill-gate/issues/new/choose) with the repo and the `file:line`.

## Working on the code

You need Node.js 18+ and git. There is nothing to install.

```bash
npm test             # all tests
npm run demo         # scan the sample skills
npm run leaderboard  # rebuild docs/index.html after changing benchmarks/
```

## Where things are

| Path | What it does |
| :--- | :--- |
| `src/cli/` | options, one function per command, output |
| `src/source.mjs` | `owner/repo`, URL or folder to a local folder and its commit |
| `src/discovery.mjs`, `src/files.mjs`, `src/frontmatter.mjs` | find skills and read their files |
| `src/fleet.mjs` | skills already installed on this machine |
| `src/security.mjs` | works out what the rules need to know about a file, runs them, computes the score |
| `src/rules/` | the rules, one file per kind of problem |
| `src/tokens.mjs`, `src/collisions.mjs` | token cost, trigger overlap |
| `src/capabilities.mjs` | what the scripts can do, without a judgement |
| `src/index.mjs` | puts it together into one report and a verdict |

A file or folder that cannot be read must end up in the report. Never `catch` and carry on as if it were not there.

## Changing a rule

1. Add a test with the text that was judged wrongly, and one with a real attack that must still be caught.
2. Scan a few large repos before and after. A change should add no new CRITICAL findings on repos you have read and believe are fine.
3. Keep these rules:
   - No runtime dependencies.
   - Text the skill's author controls (comments, file names, wording) may lower a finding to review. It must never turn it into `PASS`.
   - Hidden text and encoded payloads cannot be suppressed.
   - `CRITICAL` means "matches a known attack pattern". Anything a normal skill might do is `HIGH` or lower.
