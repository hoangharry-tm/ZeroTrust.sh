// Build the landing page's terminal frame from the committed demo run.
//
// The frame is the candidates pane of `zerotrust view` as the README's demo
// GIF ends. Its rows come from the run directory in docs/demo/runs/, never
// from hand-written data, so the page cannot show a candidate, verdict or
// oracle the run did not record:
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
//   - the route as runfs.CandidateRoute picks it: the route the agent named
//     in its event, else run.json's route (its method word dropped), else,
//     for a confirmed finding only, the path of its first PoC request
//     without scheme, host, query or fragment. The TUI shows a route from
//     the PoC faint, and so does the frame (routeFrom "poc");
//   - the agent's name without "exploit-" and its index, unless two agents
//     would then share a name (state.go, shortenAgents).
//
// Every value copied into the JSON is checked before it is written: the
// verdict must be one of the four the pipeline writes, the oracle one of its
// oracles, the date a date, and every other field plain printable ASCII with
// no space and none of < > " ' & ` (the run directory is untrusted text,
// and none of these values needs them). Anything else stops the script with
// exit status 1 and nothing is written; it never guesses or cleans a value.
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const RUN = '20261214-063740-2560';
const SELECTED = 6; // the candidate the GIF ends on

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const runDir = join(site, '..', 'docs', 'demo', 'runs', RUN);
const out = join(site, 'src', 'data', 'landing-frame.json');

// A value quoted in an error message, with anything outside printable ASCII
// escaped, so a planted control or bidi character never reaches the terminal.
const show = (v) =>
	String(JSON.stringify(v)).replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

const fail = (msg) => {
	console.error(`landing-frame: ${msg}`);
	process.exit(1);
};

const VERDICTS = new Set(['confirmed', 'unconfirmed', 'error', 'not_evaluated']);
const ORACLES = new Set(['canary', 'oob', 'browser']);
// Printable ASCII without space, quotes, angle brackets, ampersand or backtick.
const plain = /^[\x21\x23-\x25\x28-\x3b\x3d\x3f-\x5f\x61-\x7e]+$/;
const checked = (what, v) => {
	if (typeof v !== 'string' || !plain.test(v)) fail(`${what} is not plain printable ASCII: ${show(v)}`);
	return v;
};

const run = JSON.parse(await readFile(join(runDir, 'run.json'), 'utf8'));
if (run.run_id !== RUN) fail(`run.json names run ${show(run.run_id)}, expected ${RUN}`);
if (!run.manifest?.started) fail('run.json has no start time');
const model = checked('run.json model', run.model);
const started = new Date(run.manifest.started);
if (Number.isNaN(started.getTime())) fail('run.json start time is not a time');
const date = started.toISOString().slice(0, 10); // UTC
if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) fail(`start date ${date} is not a date`);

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

const finals = new Map((run.confirmed ?? []).map((c) => [c.id, c]));
const verdicts = new Map();
for (const e of events) if (e.kind === 'oracle_verdict') verdicts.set(e.candidate_id, e);

// run.json records a route with its method ("GET /fetch"); the table shows
// the target alone. A method with no target names no route.
const runRoute = (raw) => {
	const r = (raw ?? '').trim();
	if (!r) return '';
	const [word, ...rest] = r.split(/\s+/);
	return /^[A-Z_-]+$/.test(word) ? rest.join(' ') : r;
};
// The path of the first PoC request, as runfs.PoCRoute takes it.
const pocPath = (poc) => {
	const req = poc?.poc?.requests?.[0];
	if (!req) return '';
	let p = String(req.url ?? '').trim();
	const l = p.toLowerCase();
	for (const pre of ['http://', 'https://', '//']) {
		if (l.startsWith(pre)) {
			p = p.slice(pre.length);
			const k = p.search(/[/?#]/);
			p = k >= 0 ? p.slice(k) : '';
			break;
		}
	}
	const q = p.search(/[?#]/);
	if (q >= 0) p = p.slice(0, q);
	return p || '/';
};

const candidates = [];
for (const e of events.filter((e) => e.kind === 'candidate_submitted')) {
	const id = checked('candidate id', e.candidate_id);
	const n = Number(id.slice(RUN.length + 1));
	if (!id.startsWith(`${RUN}-`) || !Number.isInteger(n) || n < 1) fail(`unexpected candidate id ${show(id)}`);
	const v = verdicts.get(id);
	if (!v) fail(`candidate ${id} has no oracle_verdict event`);
	if (!VERDICTS.has(v.verdict)) fail(`candidate ${id} has an unknown verdict ${show(v.verdict)}`);
	const verdict = finals.has(id) ? 'confirmed' : v.verdict;
	if (finals.has(id) !== (v.verdict === 'confirmed')) fail(`run.json and events disagree on ${id}`);

	let route = (e.route ?? '').trim();
	let routeFrom = 'event';
	if (!route) {
		route = runRoute(finals.get(id)?.route);
		routeFrom = 'run.json';
	}
	if (!route && verdict === 'confirmed') {
		route = pocPath(JSON.parse(await readFile(join(runDir, 'pocs', `${id}.json`), 'utf8')));
		routeFrom = 'poc';
	}
	if (!route) routeFrom = 'none';
	else checked(`route of ${id}`, route);

	let oracle = '';
	if (verdict === 'confirmed') {
		oracle = v.oracle ?? '';
		if (!ORACLES.has(oracle)) fail(`confirmed candidate ${id} names an unknown oracle ${show(oracle)}`);
	}

	candidates.push({
		id: n,
		verdict,
		class: checked(`class of ${id}`, e.class),
		route,
		routeFrom,
		oracle,
		agent: checked(`agent of ${id}`, short(checked(`agent of ${id}`, e.agent))),
	});
}
if (candidates.length !== run.candidate_count) {
	fail(`${candidates.length} candidates in events.jsonl, run.json counts ${run.candidate_count}`);
}
if (!candidates.some((c) => c.id === SELECTED)) fail(`no candidate ${SELECTED} to select`);

const frame = {
	generated: `by site/scripts/landing-frame.mjs from docs/demo/runs/${RUN}; do not edit`,
	run: RUN,
	model,
	date,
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
