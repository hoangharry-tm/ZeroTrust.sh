# Brand

The mark is a dashed square holding a solid square: an exploit, contained. The
dashed perimeter is the sandbox boundary, drawn in boundary amber; the core is
drawn in the text colour. There is no circle, padlock, shield or gradient.

Colours come from [`design/tokens.json`](../../design/tokens.json). "Dark" files
are for dark backgrounds, "light" files for light backgrounds.

| File | Use |
| --- | --- |
| `mark-dark.svg`, `mark-light.svg` | the mark alone, 32×32 grid |
| `logo-dark.svg`, `logo-light.svg` | mark + wordmark lockup |
| `wordmark-dark.svg`, `wordmark-light.svg` | wordmark alone |
| `favicon.svg` | the mark; follows the browser's colour scheme |
| `social-card.svg`, `social-card.png` | 1280×640 repository / link preview card |
| `variants/mark-{a,b,c}-{dark,light}.svg` | the three candidate marks, kept until one is chosen |

## Construction

The mark sits on a 32-unit grid and every edge lands on an even unit, so it
renders on whole pixels at 16, 32 and 128px.

- **A (current):** 2-unit perimeter with solid corners and one centred dash per
  side; a centred 12-unit core.
- **B:** 2-unit perimeter in a finer rhythm (five dashes per side); an 8-unit
  core pushed into the lower-right corner, held against the wall rather than
  centred.
- **C:** 4-unit corner brackets with one wide opening per side; an 8-unit core
  the width of each opening.

The wordmark `ZeroTrust.sh` is IBM Plex Mono Medium (500), one colour, converted
to outlines so it renders on GitHub and in image previews without the font
installed. Plex is under the SIL Open Font License. The social card text is
outlined the same way (Plex Sans Regular for the sentence).

## Clear space and size

- Keep clear space on every side equal to the core of mark A: 3/8 of the mark's
  height (12px around a 32px mark).
- The mark works down to 16px; below that, use the wordmark alone.
- The lockup should be at least 20px tall.

## Do

- Use the dark files on surfaces from the graphite ramp and the light files on
  the off-white page.
- Use the mark in one colour (all text colour) where amber cannot be shown, for
  example on a one-colour print or a terminal.
- Keep amber to the perimeter. It is structural, never a fill or a glow.

## Don't

- Recolour the core in the alarm red: red means an oracle-confirmed exploit and
  nothing else.
- Add gradients, shadows, glows, rounded corners above 2px or a container
  behind the mark.
- Set the wordmark in another face, weight or case, or split it into two
  colours.
- Stretch, rotate or re-space the dashes.
