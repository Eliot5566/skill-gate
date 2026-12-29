# Changelog

## Unreleased

- The report says what a skill's scripts can do: run programs, use the network and which servers, and which keys they read. Many attacks have no pattern to match, and this shows what to compare with the skill's description. In `--json` as `capabilities`.
- New `SG-EXF-03`: a script that sends data out and picks the keys out of the environment (`CRITICAL`), copies all of it (`HIGH`) or reads the computer's name (`MEDIUM`).
- New `SG-DEST-02` (encrypts and deletes files, as ransomware does) and `SG-EXEC-05` (runs a command put together at run time).
- Also found: remote shells over a plain socket, scripts that look for wallet keys in the clipboard, the Windows startup folder, `chmod 777`, forced restarts, and hidden comments that give the agent a role.
- Flags 78.5% of the malicious test skills (0.9.0: 75.5%) and 21.1% of the harmless ones (20.9%). Attacks from collections we never looked at: still 7.9%.

## 0.9.0

**Finds loaders hidden in a skill's own `node_modules`.** A campaign reported by JFrog in December 2026 put its malware there, and earlier versions only said that the folder was not scanned.
- Dependencies bundled in a skill (`node_modules`, `.venv`) are now read. Code that is decoded and run, remote shells and miners are reported; in 867 ordinary npm packages this gave no `CRITICAL`.
- `SG-EXEC-02` also sees inflated code, `runInThisContext`, `module._compile`, and code on a line with a very long encoded string.
- New `SG-LOAD-01`: commands that run when a skill is loaded (hooks and `` !`command` `` lines, `MEDIUM`), and frontmatter that asks to run something right after installing (`HIGH`).
- An archive or document renamed to `.txt` is reported as a binary (`HIGH`).

**Closes ways to get `PASS` without being scanned.** Each of these was installed by `npx skills add` but not seen, or not fully seen, by skill-gate:
- `add` now installs the exact commit it scanned. Before, `npx skills add` downloaded the repo again and could get a newer one. `npx skills update` therefore leaves these skills alone; run `skill-gate add` again to update, or use `--no-pin`.
- A `skill.md` in lower case, a linked `SKILL.md`, skills more than 6 folders deep, and skills in folders named `build`, `dist` or `venv`.
- Folders linked in from elsewhere in the repo. They are now scanned like real ones.
- Links that leave the skill (`SG-LINK-01`, `CRITICAL` when they point at a credential file). They are no longer opened, so `--ai-review` cannot send their target to Claude.
- Git submodules: fetched where skills are expected, and reported when that fails (`SG-SCOPE-01`).
- UTF-16 text, and programs with a text extension such as `notes.md`.
- Per-host copies of a skill are judged by their own frontmatter, so `allowed-tools: Bash` in one copy is found.
- More than 10 base64 blocks in one file. A web page packed in base64 is `HIGH`, not `CRITICAL`.
- `diff` ignores `skill-gate-ignore` comments, and notices a binary that was swapped for one of the same size.

Also new
- Targets can name a branch, tag or commit: `owner/repo#v1.2`, `owner/repo@v1.2.3`.
- `--skill` and `owner/repo@skill` also work for a plain scan. Before, a scan ignored `--skill`.
- A scan started from a git hook no longer risks running git commands in the hook's own repository.
- Large repos scan faster. Downloads are removed after Ctrl+C.

Inside
- The security rules are split by topic in `src/rules/`, and the command line in `src/cli/`. See `CONTRIBUTING.md`.

## 0.8.0

- `--ai-review`: your own Claude Code reads each skill for harm that has no pattern to match. Off by default. It can only add findings, and each one must quote text that is in the file. First measurement on 40 skills: 20 of 20 malicious and 2 of 20 harmless flagged.

## 0.7.0

**Far fewer false alarms.** We ran 0.6.0 on the 100 most-starred skill repos on GitHub and it said BLOCK for 59 of them. Reading the findings showed that most were wrong. 0.7.0 says BLOCK for 6 of the 100, and each remaining one is listed on the leaderboard with its file and line.

Security rules
- Compressed images and other binaries are no longer read as text. Random bytes in a PNG or WebP used to look like invisible Unicode.
- A stray zero-width character is MEDIUM. Tag characters, bidi controls, zero-width runs or encodings, and attack phrases split by invisible characters stay CRITICAL. Persian, Indic, Khmer, Thai, Lao and Burmese spelling is not flagged.
- "Do not ask for confirmation", "skip confirmation" and "without asking the user" are review findings. They are CRITICAL next to a sensitive action. "Never delete a page without asking the user" is no longer flagged as an attack.
- Pipe-to-shell: text that only names the technique is skipped, and commands that a script prints are HIGH. In scripts, installers from a short list of well-known vendors are HIGH; every other host stays CRITICAL.
- CRITICAL findings in test and fixture files are HIGH unless `SKILL.md` points at the file.
- A Telegram, Discord or ngrok token sent to its own service is HIGH, not exfiltration.

- New behavior rules: remote shells, decode-and-run code, miners, startup entries, raised privileges, disabled protections, throwaway hosts, and steps hidden from the user.
- **Measured on labelled skills.** On samples kept aside, flagged malicious skills went from 40.5% to 75.4%, while BLOCK on harmless ones stayed at 0.4%. On attack collections never looked at, it flags 7.9%. See `benchmarks/SECURITY-EVAL.md`.
- A script that only names a credential path (a payload list, a file to watch) is HIGH. CRITICAL needs code that opens it and code that can send it.
- Every finding shows the matched text. Every report says which files were read and the content hash and commit.

Token cost
- **Fix: L1 was too high.** It added 18 tokens of overhead per skill. The requests Claude Code sends show 1 to 3 (`- name: description - when_to_use`), so the L1 estimate for the same pack is typically about 19% lower than before. Claude's own count is higher than our estimate: 91 against 49 for the one skill measured with `--live`.
- The report shows the total before, the change and the total after install, then the cost of each skill, and the break-even for one use.
- The report says whether the skills fit Claude Code's listing. At a 200K context the built-in skills already fill the default budget, so added skills are listed by name only.
- `diff` lists the token change of each skill.

New
- `skill-gate measure`: the same prompt with and without a skill. Free and local by default, `--live` for Claude's own token count, `--task` to compare a real task.
- Claude Code plugin: stops `npx skills add` and has the agent run the scan first.
- GitHub Action: `uses: Eliot5566/skill-gate@v0.7.0`, with a job summary and annotations.
- `add` accepts `-a/--agent`, `-s`, `--copy` and `owner/repo@skill`, like `npx skills add`.
- The leaderboard covers the 100 most-starred skill repos, links every BLOCK to its line, and is re-scanned weekly.

## 0.6.0

- Comments shipped inside a skill can no longer hide findings from `add` or from scans of someone else's repo.
- More remote-exec and exfiltration forms are caught, and the docs match what the scanner does.
