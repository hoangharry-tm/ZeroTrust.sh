// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { satteri } from '@astrojs/markdown-satteri';
import { baseLinks } from './plugins/base-links.mjs';
import { codeThemes } from './plugins/code-theme.mjs';
import { tableNumerals } from './plugins/table-numerals.mjs';

// Where the site is served. Moving it (a custom domain, for example) is a
// change to these two constants only: content links are written root-relative
// ("/docs/cli/") and plugins/base-links.mjs prefixes BASE at build time.
const SITE = 'https://hoangharry-tm.github.io';
const BASE = '/ZeroTrust.sh';

const REPO = 'https://github.com/hoangharry-tm/ZeroTrust.sh';

export default defineConfig({
	site: SITE,
	base: BASE,
	trailingSlash: 'always',
	markdown: {
		processor: satteri({ hastPlugins: [baseLinks(BASE), tableNumerals()] }),
	},
	integrations: [
		starlight({
			title: 'ZeroTrust.sh',
			// Mark A and the outlined wordmark. The files are checked copies of
			// docs/brand/ (scripts/sync-design.mjs).
			logo: {
				light: './src/assets/brand/logo-light.svg',
				dark: './src/assets/brand/logo-dark.svg',
				alt: 'ZeroTrust.sh',
				replacesTitle: true,
			},
			favicon: '/favicon.svg',
			head: [
				{ tag: 'meta', attrs: { property: 'og:image', content: `${SITE}${BASE}/social-card.png` } },
				{ tag: 'meta', attrs: { property: 'og:image:width', content: '1280' } },
				{ tag: 'meta', attrs: { property: 'og:image:height', content: '640' } },
				{ tag: 'meta', attrs: { name: 'twitter:image', content: `${SITE}${BASE}/social-card.png` } },
			],
			description:
				'A white-box agentic penetration tester for web applications that reports only exploits a deterministic oracle confirmed.',
			social: [{ icon: 'github', label: 'GitHub', href: REPO }],
			editLink: { baseUrl: `${REPO}/edit/main/site/` },
			lastUpdated: false,
			// tokens.css is a checked copy of design/tokens.css; theme.css maps
			// Starlight's properties onto it.
			customCss: ['./src/styles/fonts.css', './src/styles/tokens.css', './src/styles/theme.css'],
			expressiveCode: {
				themes: codeThemes,
				// The token colours already pass 4.5:1 on surface-2; keep them exact.
				minSyntaxHighlightingColorContrast: 0,
				// A plain well for every block: no terminal title bar or window dots.
				defaultProps: { frame: 'code' },
				styleOverrides: {
					borderRadius: '1px', // plus the 1px border: 2px outside
					borderWidth: '1px',
					codeFontSize: '0.875rem',
					codeLineHeight: '1.6',
					codePaddingBlock: '0.75rem',
					codePaddingInline: '1rem',
					uiFontSize: '0.8125rem',
					frames: {
						frameBoxShadowCssValue: 'none',
						terminalTitlebarDotsOpacity: '0',
						editorActiveTabIndicatorHeight: '0px',
					},
				},
			},
			plugins: [
				// Fails `astro build` on any broken internal link or anchor.
				starlightLinksValidator({ errorOnFallbackPages: false }),
			],
			sidebar: [
				{
					label: 'Start here',
					items: [
						{ label: 'Overview', slug: 'docs' },
						{ label: 'Getting started', slug: 'docs/getting-started' },
					],
				},
				{
					label: 'Concepts',
					items: [
						{ label: 'How a run works', slug: 'docs/concepts' },
						{ label: 'Oracles', slug: 'docs/oracles' },
						{ label: 'Sandbox and threat model', slug: 'docs/sandbox' },
						{ label: 'Architecture', slug: 'docs/architecture' },
					],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'CLI', slug: 'docs/cli' },
						{ label: 'zerotrust.yaml', slug: 'docs/configuration' },
						{ label: 'Run output', slug: 'docs/reports' },
						{ label: 'Limitations', slug: 'docs/limitations' },
					],
				},
				{
					label: 'Design decisions',
					items: [
						{ label: 'Index', slug: 'design' },
						{ autogenerate: { directory: 'design/adr' } },
					],
				},
				{
					label: 'Project',
					items: [
						{ label: 'Benchmark results', slug: 'benchmarks' },
						{ label: 'Changelog', slug: 'changelog' },
						{ label: 'Contributing', slug: 'contributing' },
						{ label: 'Authorised use', slug: 'authorised-use' },
						{ label: 'Security', slug: 'security' },
						{ label: 'Contact', slug: 'contact' },
					],
				},
			],
		}),
	],
});
