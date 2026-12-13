package htmlreport

import (
	"embed"
	"encoding/base64"
	"fmt"
	"image/color"
	"strings"

	"github.com/hoangharry-tm/ZeroTrust.sh/internal/ui/theme"
)

//go:embed fonts/*.woff2
var fontFS embed.FS

// latinRange is the unicode-range of the embedded latin subset (see
// fonts/README.md); other characters fall back to the system font.
const latinRange = "U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD"

// The faces the design uses: Plex Sans 400/500/600 (600 for the h1 only) and
// Plex Mono 400/500.
var faces = []struct {
	family, file string
	weight       int
}{
	{"IBM Plex Sans", "fonts/ibm-plex-sans-latin-400-normal.woff2", 400},
	{"IBM Plex Sans", "fonts/ibm-plex-sans-latin-500-normal.woff2", 500},
	{"IBM Plex Sans", "fonts/ibm-plex-sans-latin-600-normal.woff2", 600},
	{"IBM Plex Mono", "fonts/ibm-plex-mono-latin-400-normal.woff2", 400},
	{"IBM Plex Mono", "fonts/ibm-plex-mono-latin-500-normal.woff2", 500},
}

// fontFaces returns @font-face rules with the fonts inlined as data: URIs.
func fontFaces() string {
	var b strings.Builder
	for _, f := range faces {
		data, err := fontFS.ReadFile(f.file)
		if err != nil {
			panic("htmlreport: embedded font missing: " + f.file) // embed guarantees presence
		}
		fmt.Fprintf(&b, "@font-face { font-family: %q; font-style: normal; font-weight: %d; font-display: swap; "+
			"src: url(data:font/woff2;base64,%s) format(\"woff2\"); unicode-range: %s; }\n",
			f.family, f.weight, base64.StdEncoding.EncodeToString(data), latinRange)
	}
	return b.String()
}

func hex(c color.RGBA) string { return fmt.Sprintf("#%02X%02X%02X", c.R, c.G, c.B) }

func paletteVars(b *strings.Builder, indent string, p theme.Palette) {
	vars := []struct {
		name string
		c    color.RGBA
	}{
		{"surface-0", p.Surface0}, {"surface-1", p.Surface1}, {"surface-2", p.Surface2},
		{"line", p.Line}, {"line-strong", p.LineStrong},
		{"text-faint", p.TextFaint}, {"text-muted", p.TextMuted}, {"text-body", p.TextBody}, {"text-emph", p.TextEmph},
		{"accent", p.Accent}, {"alarm", p.Alarm},
	}
	for _, v := range vars {
		fmt.Fprintf(b, "%s--zt-%s: %s;\n", indent, v.name, hex(v.c))
	}
}

// tokenCSS returns the colour custom properties for dark (the default) and
// light (prefers-color-scheme), taken from the generated theme package so
// the report cannot drift from design/tokens.json.
func tokenCSS() string {
	var b strings.Builder
	b.WriteString(":root {\n  color-scheme: dark;\n")
	paletteVars(&b, "  ", theme.Dark)
	b.WriteString("}\n@media (prefers-color-scheme: light) {\n  :root {\n    color-scheme: light;\n")
	paletteVars(&b, "    ", theme.Light)
	b.WriteString("  }\n}\n")
	return b.String()
}
