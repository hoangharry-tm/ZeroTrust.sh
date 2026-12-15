# Replays a scrubbed recorded run in the zerotrust TUI and records it with VHS
# (https://github.com/charmbracelet/vhs). Needs vhs 2.0.0 and the IBM Plex
# Mono font. No Docker, model or network: view only reads the run directory,
# docs/demo/runs/20261214-063740-2560 (see docs/demo/README.md).
#
#   make build
#   vhs docs/demo/demo.tape          # from the repository root
#
# This overwrites docs/demo/demo.gif. The committed GIF was rendered from this
# tape with the viewer built at commit 46e7d0e; the demo's frames have stayed
# byte-identical with the viewer through the current ui/final branch (checked
# by replaying the run in tmux and comparing the captured panes).
# Only the hidden setup below has changed since that render, so that the tape
# runs from a repository checkout; the typed command and every visible
# timing are the same.
#
# The terminal is 120x44 (FontSize 14, 1148x990). Colours are the dark palette
# from design/tokens.json. The TUI paints its own truecolor tokens; the ANSI
# slots below only affect the shell prompt, and slots the design system has no
# role for are mapped to its greys.

Output docs/demo/demo.gif

Set Shell "bash"
Set FontFamily "IBM Plex Mono"
Set FontSize 14
Set LineHeight 1.2
Set Width 1148
Set Height 990
Set Padding 20
Set Margin 0
Set BorderRadius 0
Set CursorBlink false
Set TypingSpeed 30ms
Set Theme { "name": "Containment", "background": "#0B0C0D", "foreground": "#C9CBCD", "selection": "#191A1C", "cursor": "#E8A33D", "black": "#0B0C0D", "red": "#FF5D47", "green": "#C9CBCD", "yellow": "#E8A33D", "blue": "#A6A8AC", "magenta": "#A6A8AC", "cyan": "#A6A8AC", "white": "#C9CBCD", "brightBlack": "#84868A", "brightRed": "#FF5D47", "brightGreen": "#ECEDEE", "brightYellow": "#E8A33D", "brightBlue": "#C9CBCD", "brightMagenta": "#C9CBCD", "brightCyan": "#C9CBCD", "brightWhite": "#ECEDEE" }

Env COLORTERM "truecolor"

Hide
Type "export PS1='$ ' && cd docs/demo && export PATH=$PWD/../../build:$PATH && clear"
Enter
Sleep 500ms
Show

Sleep 700ms
Type "zerotrust view runs/20261214-063740-2560 --speed 12"
Sleep 600ms
Enter

# The replay of the whole run takes about 16 s from Enter at --speed 12
# (measured); the elapsed clock reaches 3:28 about 19 s into the GIF. 20 s
# leaves a margin before Tab.
Sleep 20s

# Two Tabs move focus to the candidates table; arrows select, the evidence
# pane follows the selection.
Tab
Sleep 400ms
Tab
Sleep 2500ms

# 2: ssrf, proven out of band.
Down
Sleep 5s

# 3: the same SSRF found by a second agent, passed over quickly.
Down
Sleep 1500ms

# 4: ssti, canary.
Down
Sleep 4500ms

# 5: xss, browser.
Down
Sleep 6500ms

# 6: authz / IDOR, canary. Final hold.
Down
Sleep 6s
