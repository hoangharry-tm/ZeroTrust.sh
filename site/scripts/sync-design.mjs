// Keep the site's copies of the design system in step with the repository.
//
// design/tokens.css (generated from design/tokens.json) and the brand files in
// docs/brand/ are the sources of truth. The site needs them inside site/ so
// Astro can bundle them, so this script copies them in:
//
//   node scripts/sync-design.mjs           copy every source over its copy
//   node scripts/sync-design.mjs --check   exit 1 if any copy differs
//
// `npm run build` runs the check first (the "prebuild" script), so a site
// built from drifted copies fails instead of shipping stale tokens or marks.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(site, '..');

// [source relative to the repository root, copy relative to site/]
const files = [
	['design/tokens.css', 'src/styles/tokens.css'],
	['docs/brand/logo-dark.svg', 'src/assets/brand/logo-dark.svg'],
	['docs/brand/logo-light.svg', 'src/assets/brand/logo-light.svg'],
	['docs/brand/favicon.svg', 'public/favicon.svg'],
	['docs/brand/social-card.png', 'public/social-card.png'],
];

const check = process.argv.includes('--check');
const drifted = [];

for (const [from, to] of files) {
	const src = join(repo, from);
	const dst = join(site, to);
	const want = await readFile(src);
	let have = null;
	try {
		have = await readFile(dst);
	} catch (err) {
		if (err.code !== 'ENOENT') throw err;
	}
	if (have !== null && want.equals(have)) continue;
	if (check) {
		drifted.push(have === null ? `site/${to} is missing (source: ${from})` : `site/${to} differs from ${from}`);
		continue;
	}
	await mkdir(dirname(dst), { recursive: true });
	await writeFile(dst, want);
	console.log(`synced ${from} -> site/${relative(site, dst)}`);
}

if (drifted.length > 0) {
	console.error('Design files out of sync:');
	for (const line of drifted) console.error(`  ${line}`);
	console.error('Run `npm run sync:design` in site/ and commit the result.');
	process.exit(1);
}
if (check) console.log(`design files in sync (${files.length} checked)`);
