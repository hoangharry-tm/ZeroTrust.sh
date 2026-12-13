# Records a GIF with VHS (https://github.com/charmbracelet/vhs):
# `zerotrust view` replaying a finished run directory in the TUI. It needs no
# Docker, model or network: view only reads RUN_DIR/events.jsonl and the
# files beside it.
#
#   make build
#   vhs docs/demo/demo.tape          # from the repository root
#
# The run directory below is internal/ui/htmlreport/testdata/vulnapp-run, a
# SYNTHETIC fixture written by hand for the report tests (its README says so).
# It keeps the tape runnable today. Do not publish a GIF recorded from it as
# a demo of the tool. That is why Output below is demo-synthetic.gif, which
# .gitignore excludes. Before generating the README's GIF, replace the path
# with a committed directory from a real run, set Output to
# docs/demo/demo.gif, and caption the GIF with that run's model and date.
#
# Colours are the dark palette from design/tokens.json. The TUI paints its own
# truecolor tokens; the ANSI slots below only affect the shell prompt, and
# slots the design system has no role for are mapped to its greys.

Output docs/demo/demo-synthetic.gif

Set Shell "bash"
Set FontFamily "IBM Plex Mono, JetBrains Mono, SF Mono, Menlo, monospace"
Set FontSize 16
Set LineHeight 1.2
# About 100 columns by 30 rows at this font size.
Set Width 1000
Set Height 620
Set Padding 20
Set Margin 0
Set BorderRadius 0
Set CursorBlink false
Set TypingSpeed 35ms
Set Theme { "name": "Containment", "background": "#0B0C0D", "foreground": "#C9CBCD", "selection": "#191A1C", "cursor": "#E8A33D", "black": "#0B0C0D", "red": "#FF5D47", "green": "#C9CBCD", "yellow": "#E8A33D", "blue": "#A6A8AC", "magenta": "#A6A8AC", "cyan": "#A6A8AC", "white": "#C9CBCD", "brightBlack": "#84868A", "brightRed": "#FF5D47", "brightGreen": "#ECEDEE", "brightYellow": "#E8A33D", "brightBlue": "#C9CBCD", "brightMagenta": "#C9CBCD", "brightCyan": "#C9CBCD", "brightWhite": "#ECEDEE" }

Env COLORTERM "truecolor"

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Sleep 500ms
Type "./build/zerotrust view internal/ui/htmlreport/testdata/vulnapp-run --speed 10"
Sleep 600ms
Enter

# The fixture spans about three and a half minutes of run time; at --speed 10
# the replay takes a little over 20 seconds. The TUI stays up when it ends.
Sleep 24s

# Tab twice moves focus from the stages pane, past the detail pane, to the
# candidates; two steps down select the third candidate and Enter opens its
# evidence in the detail pane.
Tab
Sleep 500ms
Tab
Sleep 800ms
Down
Sleep 800ms
Down
Sleep 800ms
Enter
Sleep 4s

Type "q"
Sleep 1s
