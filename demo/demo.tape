# Renders demo/skill-gate.gif for the README.
# Local:  brew install vhs   (or: go install github.com/charmbracelet/vhs@latest; needs ttyd + ffmpeg)
#         vhs demo/demo.tape
# CI:     Actions → "Render README GIF" → Run workflow
Output demo/skill-gate.gif

Set Shell "bash"
Set FontSize 18
Set Width 1200
Set Height 720
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms
Set Padding 20

Hide
Type "alias skill-gate='node bin/skill-gate.mjs' && export SG_TMP=$(mktemp -d) && git clone -q --depth 1 https://github.com/BagelHole/devops-security-agent-skills $SG_TMP/bagel && git clone -q --depth 1 https://github.com/obsidianmd/obsidian-skills $SG_TMP/obsidian && clear"
Enter
Sleep 8s
Show

Type "skill-gate add $SG_TMP/bagel -g --dry-run | head -40"
Sleep 300ms
Enter
Sleep 4s

Type "clear && skill-gate add $SG_TMP/obsidian -g --dry-run | tail -12"
Sleep 300ms
Enter
Sleep 4s
