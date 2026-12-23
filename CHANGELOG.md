# Changelog

## 0.7.0

**Far fewer false alarms.** We ran 0.6.0 on the 100 most-starred skill repos on GitHub and it said BLOCK for 59 of them. Reading the findings showed that most were wrong. 0.7.0 says BLOCK for 6 of the 100, and each remaining one is listed on the leaderboard with its file and line.

Security rules
- Compressed images and other binaries are no longer read as text. Random bytes in a PNG or WebP used to look like invisible Unicode.
- A stray zero-width character is MEDIUM. Tag characters, bidi controls, zero-width runs or encodings, and attack phrases split by invisible characters stay CRITICAL. Persian, Indic, Khmer, Thai, Lao and Burmese spelling is not flagged.
- "Do not ask for confirmation", "skip confirmation" and "without asking the user" are review findings. They are CRITICAL next to a sensitive action. "Never delete a page without asking the user" is no longer flagged as an attack.
- Pipe-to-shell: text that only names the technique is skipped, and commands that a script prints are HIGH. In scripts, installers from a short list of well-known vendors are HIGH; every other host stays CRITICAL.
- CRITICAL findings in test and fixture files are HIGH unless `SKILL.md` points at the file.
- A Telegram, Discord or ngrok token sent to its own service is HIGH, not exfiltration.

New
- Claude Code plugin: stops `npx skills add` and has the agent run the scan first.
- GitHub Action: `uses: Eliot5566/skill-gate@v0.7.0`, with a job summary and annotations.
- `add` accepts `-a/--agent`, `-s`, `--copy` and `owner/repo@skill`, like `npx skills add`.
- The leaderboard covers the 100 most-starred skill repos, links every BLOCK to its line, and is re-scanned weekly.

## 0.6.0

- Comments shipped inside a skill can no longer hide findings from `add` or from scans of someone else's repo.
- More remote-exec and exfiltration forms are caught, and the docs match what the scanner does.
