// Prefix the site base to root-relative URLs written in Markdown: link hrefs
// and image sources.
//
// Content links are written as `/docs/cli/`, not `/ZeroTrust.sh/docs/cli/`, so
// moving the site (a custom domain, a different repository name) is a change
// to BASE in astro.config.mjs alone. The plugin runs before the links
// validator, which therefore checks the prefixed form.
import { defineHastPlugin } from 'satteri';

// The URL attribute rewritten on each element.
const urlProperty = { a: 'href', img: 'src' };

/** @param {string} base the Astro `base`, e.g. "/ZeroTrust.sh" or "/" */
export function baseLinks(base) {
	const prefix = base.replace(/\/+$/, '');
	return () =>
		defineHastPlugin({
			name: 'zerotrust-base-links',
			element: {
				filter: Object.keys(urlProperty),
				visit(node, ctx) {
					const key = urlProperty[node.tagName];
					const url = key ? node.properties?.[key] : undefined;
					if (typeof url !== 'string' || prefix === '') return;
					// Root-relative only: not protocol-relative, not already prefixed.
					if (!url.startsWith('/') || url.startsWith('//')) return;
					if (url === prefix || url.startsWith(prefix + '/')) return;
					ctx.setProperty(node, key, prefix + url);
				},
			},
		});
}
