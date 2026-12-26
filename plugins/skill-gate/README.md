# skill-gate plugin

Checks Agent Skills before they are installed. When Claude is about to run `npx skills add <source>`, a hook stops the command and gives Claude the scanning version of it. The scan looks for hidden instructions, credential theft and remote code, and shows how many tokens the skills add.

## What it runs, fetches and sends

- **A hook on shell commands.** `hooks/guard.mjs` reads the text of each Bash or PowerShell command that Claude is about to run. It denies `npx skills add` and does nothing to other commands. It makes no network call and writes no file.
- **The scanner, from npm.** The hook and the `skill-gate` skill tell Claude to run `npx @eliot5566/skill-gate` at the exact version of this plugin. The package has no runtime dependencies.
- **Downloads.** The scanner fetches the skill's repository with git. After a clean scan, or after you agree to a warning, it runs `npx skills add` to install.
- **No telemetry in skill-gate.** `npx skills` is a separate tool and has its own. The scan runs on your computer and does not send skill contents anywhere. The optional `--ai-review` flag sends the text of a skill to Claude with your own Claude Code sign-in; this plugin never adds that flag.

## Limits

- `PASS` means that no known attack pattern was found. It is not proof that a skill is safe.
- Skills copied by hand, cloned with git or installed through other plugins do not pass through the hook.

## Install

```
/plugin install skill-gate --marketplace Eliot5566/skill-gate
```

Needs Node.js 18 or later, and git. Source, measured accuracy and full documentation: https://github.com/Eliot5566/skill-gate
