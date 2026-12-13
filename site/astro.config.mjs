// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { satteri } from '@astrojs/markdown-satteri';
import { baseLinks } from './plugins/base-links.mjs';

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
		processor: satteri({ hastPlugins: [baseLinks(BASE)] }),
	},
	integrations: [
		starlight({
			title: 'ZeroTrust.sh',
			description:
				'A white-box agentic penetration tester for web applications that reports only exploits a deterministic oracle confirmed.',
			social: [{ icon: 'github', label: 'GitHub', href: REPO }],
			editLink: { baseUrl: `${REPO}/edit/v2/site/` },
			lastUpdated: false,
			// Placeholder for the design-system tokens a later change fills in.
			customCss: ['./src/styles/fonts.css', './src/styles/tokens.css'],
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
						{ label: 'Benchmarks', slug: 'benchmarks' },
						{ label: 'Changelog', slug: 'changelog' },
						{ label: 'Contributing', slug: 'contributing' },
						{ label: 'Security', slug: 'security' },
						{ label: 'Contact', slug: 'contact' },
					],
				},
			],
		}),
	],
});
