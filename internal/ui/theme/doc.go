// Package theme holds the ZeroTrust.sh design tokens for terminal UIs.
//
// tokens_gen.go is generated from design/tokens.json; edit the JSON, never the
// generated file. The 16-colour ANSI palette is the baseline the TUI is
// designed for; the Dark and Light truecolor palettes are an enhancement that
// a renderer may downsample. The package depends only on image/color, so it
// carries no terminal library.
package theme

//go:generate go run ../../../design/cmd/gentokens -root ../../..
