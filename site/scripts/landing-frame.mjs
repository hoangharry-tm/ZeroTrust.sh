// Build the landing page's terminal frame from the committed demo run.
//
// The frame is the candidates pane of `zerotrust view` at the end of the
// README's demo GIF. Its rows come from the run directory in
// docs/demo/runs/, never from hand-written data, so the page cannot show a
// candidate, verdict or oracle the run did not record:
//
//   node scripts/landing-frame.mjs           write src/data/landing-frame.json
//   node scripts/landing-frame.mjs --check   exit 1 if that file is stale
//
// `npm run build` runs the check first (the "prebuild" script).
//
// Each column is derived the way the TUI derives it (internal/ui/tui):
//   - candidates in the order they were submitted (candidate_submitted);
//   - the verdict from run.json (its confirmed list), else the last
//     oracle_verdict event, and the confirming oracle from that event;
//   - the route the agent named, else the path of the first PoC request,
//     without its query string (the TUI shows such a route as a path alone);
//   - the agent's name without "exploit-" and its index, unless two agents
//     would then share a name (state.go, shortenAgents).
// Anything this script does not expect stops it, rather than guessing.
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const RUN = '20261214-063740-2560';
const SELECTED = 6; // the candidate the GIF ends on

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const runDir = join(site, '..', 'docs', 'demo', 'runs', RUN);
const out = join(site, 'src', 'data', 'landing-frame.json');

const fail = (msg) => {
	console.error(`landing-frame: ${msg}`);
	process.exit(1);
};

const run = JSON.parse(await readFile(join(runDir, 'run.json'), 'utf8'));
if (run.run_id !== RUN) fail(`run.json names run ${run.run_id}, expected ${RUN}`);
if (!run.model || !run.manifest?.started) fail('run.json has no model or start time');

const events = (await readFile(join(runDir, 'events.jsonl'), 'utf8'))
	.split('\n')
	.filter((l) => l.trim())
	.map((l) => JSON.parse(l));

// Display names for every agent in the log, as the TUI shortens them.
const agentNames = [...new Set(events.map((e) => e.agent).filter(Boolean))];
const base = (name) => {
	let b = name.replace(/^exploit-/, '');
	const j = b.lastIndexOf('-');
	if (j > 0 && /^\d+$/.test(b.slice(j + 1))) b = b.slice(0, j);
	return b;
};
const shared = new Map();
for (const a of agentNames) shared.set(base(a), (shared.get(base(a)) ?? 0) + 1);
const short = (name) => (shared.get(base(name)) === 1 ? base(name) : name.replace(/^exploit-/, ''));

const confirmed = new Set((run.confirmed ?? []).map((c) => c.id));
const verdicts = new Map();
for (const e of events) if (e.kind === 'oracle_verdict') verdicts.set(e.candidate_id, e);

const printable = /^[\x21-\x7e]+$/;
const candidates = [];
for (const e of events.filter((e) => e.kind === 'candidate_submitted')) {
	const id = e.candidate_id;
	const n = Number(id.slice(RUN.length + 1));
	if (!id.startsWith(`${RUN}-`) || !Number.isInteger(n)) fail(`unexpected candidate id ${id}`);
	const v = verdicts.get(id);
	if (!v) fail(`candidate ${id} has no oracle_verdict event`);
	const verdict = confirmed.has(id) ? 'confirmed' : v.verdict;
	if (confirmed.has(id) !== (v.verdict === 'confirmed')) fail(`run.json and events disagree on ${id}`);

	let route = e.route ?? '';
	if (!route && verdict === 'confirmed') {
		const poc = JSON.parse(await readFile(join(runDir, 'pocs', `${id}.json`), 'utf8'));
		route = new URL(poc.poc.requests[0].url, 'http://target').pathname;
	}
	if (route && !printable.test(route)) fail(`route of ${id} is not plain printable ASCII`);

	candidates.push({
		id: n,
		verdict,
		class: e.class,
		route,
		oracle: verdict === 'confirmed' ? (v.oracle ?? '') : '',
		agent: short(e.agent),
	});
}
if (candidates.length !== run.candidate_count) {
	fail(`${candidates.length} candidates in events.jsonl, run.json counts ${run.candidate_count}`);
}
if (!candidates.some((c) => c.id === SELECTED)) fail(`no candidate ${SELECTED} to select`);

const frame = {
	generated: `by site/scripts/landing-frame.mjs from docs/demo/runs/${RUN}; do not edit`,
	run: RUN,
	model: run.model,
	date: new Date(run.manifest.started).toISOString().slice(0, 10), // UTC
	command: `zerotrust view runs/${RUN} --speed 12`,
	selected: SELECTED,
	candidates,
};
const want = JSON.stringify(frame, null, '\t') + '\n';

if (process.argv.includes('--check')) {
	let have = null;
	try {
		have = await readFile(out, 'utf8');
	} catch (err) {
		if (err.code !== 'ENOENT') throw err;
	}
	if (have !== want) {
		console.error('site/src/data/landing-frame.json does not match the demo run.');
		console.error('Run `node scripts/landing-frame.mjs` in site/ and commit the result.');
		process.exit(1);
	}
	console.log(`landing frame matches docs/demo/runs/${RUN}`);
} else {
	await writeFile(out, want);
	console.log(`wrote src/data/landing-frame.json from docs/demo/runs/${RUN}`);
}
