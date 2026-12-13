// Code-block themes for Expressive Code, built from the design tokens.
//
// The colours are read from src/styles/tokens.css (the checked copy of
// design/tokens.css), so code blocks cannot drift from the rest of the site.
// Syntax colour is deliberately quiet: the four text levels only, no hue.
// Comments are faint, names and keys emph, literals muted, everything else
// body text.
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('../src/styles/tokens.css', import.meta.url), 'utf8');

/** The --zt-* colour values declared in the block that starts at `selector`. */
function palette(selector) {
	const start = css.indexOf(selector);
	if (start < 0) throw new Error(`tokens.css: no block for ${selector}`);
	const body = css.slice(css.indexOf('{', start) + 1, css.indexOf('}', start));
	const out = {};
	for (const [, name, value] of body.matchAll(/--zt-([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6})\s*;/g)) {
		out[name] = value;
	}
	for (const need of ['surface-1', 'surface-2', 'line', 'line-strong', 'text-faint', 'text-muted', 'text-body', 'text-emph', 'accent']) {
		if (!out[need]) throw new Error(`tokens.css: ${selector} has no --zt-${need}`);
	}
	return out;
}

function theme(name, type, c) {
	return {
		name,
		type,
		colors: {
			'editor.background': c['surface-2'],
			'editor.foreground': c['text-body'],
			'editor.selectionBackground': c['line-strong'],
			'editorLineNumber.foreground': c['text-faint'],
			'editorGroupHeader.tabsBackground': c['surface-1'],
			'editorGroupHeader.tabsBorder': c['line'],
			'tab.activeBackground': c['surface-2'],
			'tab.activeForeground': c['text-emph'],
			'tab.activeBorder': c['surface-2'],
			'tab.activeBorderTop': c['surface-2'],
			'titleBar.activeBackground': c['surface-1'],
			'titleBar.activeForeground': c['text-muted'],
			'titleBar.border': c['line'],
			'terminal.background': c['surface-2'],
			'focusBorder': c['accent'],
			'widget.shadow': '#00000000',
			'scrollbarSlider.background': c['line-strong'],
			'scrollbarSlider.hoverBackground': c['text-faint'],
		},
		tokenColors: [
			{ settings: { foreground: c['text-body'] } },
			{
				scope: ['comment', 'punctuation.definition.comment'],
				settings: { foreground: c['text-faint'] },
			},
			{
				scope: [
					'keyword',
					'storage',
					'entity.name',
					'entity.name.tag',
					'support.function',
					'support.type.property-name',
					'meta.mapping.key',
				],
				settings: { foreground: c['text-emph'] },
			},
			{
				scope: ['string', 'constant', 'variable.other.constant', 'markup.inline.raw'],
				settings: { foreground: c['text-muted'] },
			},
			{ scope: ['punctuation', 'keyword.operator'], settings: { foreground: c['text-faint'] } },
		],
	};
}

export const codeThemes = [
	theme('containment-dark', 'dark', palette('[data-theme="dark"]')),
	theme('containment-light', 'light', palette('[data-theme="light"]')),
];
