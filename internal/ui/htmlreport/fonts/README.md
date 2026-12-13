# Embedded fonts

`report.html` must work offline and its Content-Security-Policy forbids every
network fetch, so the report inlines its fonts as `data:` URIs. These files are
embedded into the binary with `embed.FS`.

| File | Family | Weight | Used for |
| --- | --- | --- | --- |
| `ibm-plex-sans-latin-400-normal.woff2` | IBM Plex Sans | 400 | body text |
| `ibm-plex-sans-latin-500-normal.woff2` | IBM Plex Sans | 500 | headings, labels |
| `ibm-plex-sans-latin-600-normal.woff2` | IBM Plex Sans | 600 | the h1 only |
| `ibm-plex-mono-latin-400-normal.woff2` | IBM Plex Mono | 400 | values, evidence panes |
| `ibm-plex-mono-latin-500-normal.woff2` | IBM Plex Mono | 500 | table headers, verdict words |

Source: the `latin` subset files of the `@fontsource/ibm-plex-sans` and
`@fontsource/ibm-plex-mono` packages, version 5.3.0, unmodified. The latin
subset covers `U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA,
U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193,
U+2212, U+2215, U+FEFF, U+FFFD`; the report declares that `unicode-range`, so
any other character falls back to the system font. Only the weights the
design uses are included.

The fonts are copyright IBM Corp. and licensed under the SIL Open Font License
1.1; the licence texts are `OFL-IBMPlexSans.txt` and `OFL-IBMPlexMono.txt`.
