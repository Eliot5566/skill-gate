# Renders demo/skill-gate.gif for the README.
# Local:  brew install vhs   (or: go install github.com/charmbracelet/vhs@latest; needs ttyd + ffmpeg)
#         vhs demo/demo.tape
# CI:     Actions → "Render README GIF" → Run workflow
Output demo/skill-gate.gif

Set Shell "bash"
Set FontSize 18
Set Width 1440
Set Height 720
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set Padding 20

Hide
Type `export SG_HOME=$PWD SKILL_GATE_NO_STAR=1 && alias skill-gate='node "$SG_HOME/bin/skill-gate.mjs"' && cd $(mktemp -d) && git clone -q --depth 1 https://github.com/BagelHole/devops-security-agent-skills && git clone -q --depth 1 https://github.com/obsidianmd/obsidian-skills && clear`
Enter
Sleep 10s
Show

# 1) A 163-skill pack: verdict, always-on token tax, collisions, gate decision
Type "skill-gate add ./devops-security-agent-skills -g --dry-run | grep -E 'VERDICT|L1 Always|HIGH   0\.5|GATE'"
Sleep 300ms
Enter
Sleep 6s

# 2) A clean pack passes and is forwarded to npx skills add
Type "clear && skill-gate add ./obsidian-skills -g --dry-run | grep -E 'VERDICT|L1 Always|GATE|DRY-RUN'"
Sleep 300ms
Enter
Sleep 5s
