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
Type `export SG_HOME=$PWD SKILL_GATE_NO_STAR=1 && alias skill-gate='node "$SG_HOME/bin/skill-gate.mjs"' && cd $(mktemp -d) && git clone -q --depth 1 https://github.com/obsidianmd/obsidian-skills && clear`
Enter
Sleep 6s
Show

# 1) Three built-in samples: PASS, WARN and a malicious skill that is blocked
Type "skill-gate demo | head -24"
Sleep 300ms
Enter
Sleep 6s

# 2) A real clean pack passes, with its token cost before and after install
Type "clear && skill-gate add ./obsidian-skills -g --dry-run | sed -n '/VERDICT/p;/TOKEN COST/,/Worth/p;/^GATE/p'"
Sleep 300ms
Enter
Sleep 5s
