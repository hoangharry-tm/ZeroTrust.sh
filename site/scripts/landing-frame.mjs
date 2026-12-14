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
// `npm run build` runs landing-frame.test.mjs and then the check first (the
// "prebuild" script).
//
// Each column is derived the way the TUI derives it (internal/ui/tui):
//   - candidates in the order they were submitted (candidate_submitted);
//   - the verdict from the last oracle_verdict event, which must agree with
//     run.json's confirmed list, and the confirming oracle from that event;
//   - the route as runfs.CandidateRoute picks it: the route the agent named
//     in its event, else run.json's route (its method word dropped, by
//     isMethod's rule), else, for a confirmed finding only, the path of its
//     first PoC request without scheme, host, query or fragment. The TUI
//     shows a route from the PoC faint, and so does the frame (routeFrom
//     "poc");
//   - the agent's name without "exploit-" and its index, unless two agents
//     would then share a name (state.go, shortenAgents).
//
// The run directory is untrusted text, so every value is checked before it
// is used, and a check that fails stops the script with exit status 1 and
// writes nothing; it never guesses, cleans or truncates a value:
//   - every file must be readable and parse, every JSONL line must be an
//     object, and every field read must have the type it is read as;
//   - the verdict must be one of the four the pipeline writes, and a
//     confirmed candidate's oracle one of its three oracles;
//   - the start time must be an RFC 3339 string;
//   - a candidate ID must be the run ID, "-" and digits, and no two
//     candidates may share an ID or a number; every confirmed ID in
//     run.json must belong to a candidate, and its counts must match;
//   - model, candidate ID, class, agent and route must be printable ASCII
//     with no space and none of < > " ' & `, within a length cap (a route
//     within runfs.MaxRouteBytes).
// Every failure is reported as one "landing-frame: " line of printable
// ASCII that names files relative to the run directory, never a host path;
// a value quoted in it has everything outside printable ASCII escaped.
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const RUN = '20261214-063740-2560';
export const SELECTED = 6; // the candidate the GIF ends on

const VERDICTS = new Set(['confirmed', 'unconfirmed', 'error', 'not_evaluated']);
const ORACLES = new Set(['canary', 'oob', 'browser']);
// Length caps in characters (every accepted value is ASCII, so also bytes).
export const CAPS = { route: 512, model: 128, agent: 64, class: 32, id: 64 };
// Printable ASCII without space, quotes, angle brackets, ampersand or backtick.
const PLAIN = /^[\x21\x23-\x25\x28-\x3b\x3d\x3f-\x5f\x61-\x7e]+$/;
// RFC 3339 date-time, as Go's time.RFC3339Nano writes it.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
// Unicode White_Space, which Go's strings.TrimSpace removes. U+FEFF is not
// in it (JavaScript's trim() would remove it).
const WS = '[\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000]';
const goTrim = (s) => s.replace(new RegExp(`^${WS}+|${WS}+$`, 'g'), '');

export class FrameError extends Error {}

// A value quoted in an error message: JSON, with everything outside
// printable ASCII escaped, cut to a readable length.
export const show = (v) => {
	let j;
	try {
		j = JSON.stringify(v);
	} catch {
		j = undefined;
	}
	if (j === undefined) j = `<${typeof v}>`;
	if (j.length > 80) j = j.slice(0, 77) + '...';
	return j.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
};

const fail = (msg) => {
	throw new FrameError(msg);
};

// The text of one error report, whatever was thrown: a FrameError's own
// message (already ASCII), else only the kind of error, never its message
// or stack, which can hold host paths or raw input.
export const report = (err) => {
	if (err instanceof FrameError) return `landing-frame: ${err.message}`;
	const kind = typeof err?.name === 'string' && /^[A-Za-z]{1,40}$/.test(err.name) ? err.name : 'error';
	return `landing-frame: unexpected ${kind}; nothing was written`;
};

const plain = (what, v, cap) => {
	if (typeof v !== 'string') fail(`${what} is not a string: ${show(v)}`);
	if (v.length > cap) fail(`${what} is longer than ${cap} characters`);
	if (!PLAIN.test(v)) fail(`${what} is not plain printable ASCII: ${show(v)}`);
	return v;
};
const optString = (what, v) => {
	if (v === undefined || v === null) return '';
	if (typeof v !== 'string') fail(`${what} is not a string: ${show(v)}`);
	return v;
};
const count = (what, v) => {
	if (!Number.isInteger(v) || v < 0) fail(`${what} is not a count: ${show(v)}`);
	return v;
};
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

// run.json records a route with its method ("GET /fetch"); the table shows
// the target alone. Like runfs.SplitRoute, the first word is a method only
// if it is upper-case letters, "-" or "_" with at least one letter, and a
// method with no target names no route.
export const runRoute = (raw) => {
	const r = goTrim(raw);
	if (!r) return '';
	const m = new RegExp(`^(\\S+)${WS}+(.*)$`, 's').exec(r);
	const word = m ? m[1] : r;
	if (/^[A-Z_-]+$/.test(word) && /[A-Z]/.test(word)) return m ? goTrim(m[2]) : '';
	return r;
};

// The path of the first PoC request, as runfs.PoCRoute takes it.
const pocPath = (poc, rel) => {
	if (!isObject(poc) || !isObject(poc.poc)) fail(`${rel} has no poc object`);
	const reqs = poc.poc.requests;
	if (reqs === undefined || reqs === null) return '';
	if (!Array.isArray(reqs)) fail(`${rel}: poc.requests is not a list`);
	if (reqs.length === 0) return '';
	if (!isObject(reqs[0])) fail(`${rel}: the first PoC request is not an object`);
	let p = goTrim(optString(`${rel}: the first PoC request's url`, reqs[0].url));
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

// buildFrame reads the run directory and returns the frame, or throws a
// FrameError. run and selected default to the committed demo.
export async function buildFrame(runDir, { run: runId = RUN, selected = SELECTED } = {}) {
	const readText = async (rel) => {
		try {
			return await readFile(join(runDir, rel), 'utf8');
		} catch {
			return fail(`cannot read ${rel}`);
		}
	};
	const parse = (text, where) => {
		try {
			return JSON.parse(text);
		} catch {
			return fail(`${where} is not valid JSON`);
		}
	};

	const run = parse(await readText('run.json'), 'run.json');
	if (!isObject(run)) fail('run.json is not an object');
	if (run.run_id !== runId) fail(`run.json names run ${show(run.run_id)}, expected ${runId}`);
	const model = plain('run.json model', run.model, CAPS.model);
	if (!isObject(run.manifest)) fail('run.json has no manifest');
	const startedRaw = run.manifest.started;
	if (typeof startedRaw !== 'string' || !RFC3339.test(startedRaw)) {
		fail(`run.json manifest.started is not an RFC 3339 time: ${show(startedRaw)}`);
	}
	const started = new Date(startedRaw);
	if (Number.isNaN(started.getTime())) fail(`run.json manifest.started is not a valid time: ${show(startedRaw)}`);
	const date = started.toISOString().slice(0, 10); // UTC
	const candidateCount = count('run.json candidate_count', run.candidate_count);
	const confirmedCount = count('run.json confirmed_count', run.confirmed_count);
	const confirmedList = run.confirmed ?? [];
	if (!Array.isArray(confirmedList)) fail('run.json confirmed is not a list');
	if (confirmedList.length !== confirmedCount) {
		fail(`run.json lists ${confirmedList.length} confirmed candidates but confirmed_count is ${confirmedCount}`);
	}
	const finals = new Map();
	for (const [i, c] of confirmedList.entries()) {
		if (!isObject(c)) fail(`run.json confirmed[${i}] is not an object`);
		const id = plain(`run.json confirmed[${i}].id`, c.id, CAPS.id);
		if (finals.has(id)) fail(`run.json lists ${id} as confirmed twice`);
		finals.set(id, optString(`run.json route of ${id}`, c.route));
	}

	const events = [];
	for (const [i, line] of (await readText('events.jsonl')).split('\n').entries()) {
		if (!line.trim()) continue;
		const e = parse(line, `events.jsonl line ${i + 1}`);
		if (!isObject(e)) fail(`events.jsonl line ${i + 1} is not an object`);
		events.push([i + 1, e]);
	}

	// Display names for every agent in the log, as the TUI shortens them.
	const agentNames = [];
	for (const [n, e] of events) {
		if (e.agent === undefined) continue;
		const a = plain(`agent on events.jsonl line ${n}`, e.agent, CAPS.agent);
		if (!agentNames.includes(a)) agentNames.push(a);
	}
	const base = (name) => {
		let b = name.replace(/^exploit-/, '');
		const j = b.lastIndexOf('-');
		if (j > 0 && /^\d+$/.test(b.slice(j + 1))) b = b.slice(0, j);
		return b;
	};
	const shared = new Map();
	for (const a of agentNames) shared.set(base(a), (shared.get(base(a)) ?? 0) + 1);
	const short = (name) => (shared.get(base(name)) === 1 ? base(name) : name.replace(/^exploit-/, ''));

	const verdicts = new Map();
	for (const [n, e] of events) {
		if (e.kind !== 'oracle_verdict') continue;
		verdicts.set(plain(`candidate_id on events.jsonl line ${n}`, e.candidate_id, CAPS.id), e);
	}

	const seenIds = new Set();
	const seenNums = new Set();
	const candidates = [];
	for (const [line, e] of events) {
		if (e.kind !== 'candidate_submitted') continue;
		const id = plain(`candidate_id on events.jsonl line ${line}`, e.candidate_id, CAPS.id);
		const suffix = id.startsWith(`${runId}-`) ? id.slice(runId.length + 1) : '';
		if (!/^\d+$/.test(suffix)) fail(`candidate id ${id} is not ${runId}-<digits>`);
		const n = Number(suffix);
		if (n < 1 || !Number.isSafeInteger(n)) fail(`candidate id ${id} has no usable number`);
		if (seenIds.has(id)) fail(`candidate ${id} was submitted twice`);
		if (seenNums.has(n)) fail(`candidate ${id} repeats candidate number ${n}`);
		seenIds.add(id);
		seenNums.add(n);

		const v = verdicts.get(id);
		if (!v) fail(`candidate ${id} has no oracle_verdict event`);
		if (!VERDICTS.has(v.verdict)) fail(`candidate ${id} has an unknown verdict ${show(v.verdict)}`);
		if (finals.has(id) !== (v.verdict === 'confirmed')) fail(`run.json and events disagree on ${id}`);
		const verdict = v.verdict;

		let route = goTrim(optString(`route of ${id}`, e.route));
		let routeFrom = 'event';
		if (!route) {
			route = runRoute(finals.get(id) ?? '');
			routeFrom = 'run.json';
		}
		if (!route && verdict === 'confirmed') {
			const rel = `pocs/${id}.json`;
			route = pocPath(parse(await readText(rel), rel), rel);
			routeFrom = 'poc';
		}
		if (!route) routeFrom = 'none';
		else plain(`route of ${id}`, route, CAPS.route);

		let oracle = '';
		if (verdict === 'confirmed') {
			oracle = v.oracle;
			if (!ORACLES.has(oracle)) fail(`confirmed candidate ${id} names an unknown oracle ${show(oracle)}`);
		}

		candidates.push({
			id: n,
			verdict,
			class: plain(`class of ${id}`, e.class, CAPS.class),
			route,
			routeFrom,
			oracle,
			agent: plain(`agent of ${id}`, short(plain(`agent of ${id}`, e.agent, CAPS.agent)), CAPS.agent),
		});
	}
	for (const id of finals.keys()) {
		if (!seenIds.has(id)) fail(`run.json lists ${id} as confirmed, but no such candidate was submitted`);
	}
	if (candidates.length !== candidateCount) {
		fail(`${candidates.length} candidates in events.jsonl, run.json counts ${candidateCount}`);
	}
	if (!candidates.some((c) => c.id === selected)) fail(`no candidate ${selected} to select`);

	return {
		generated: `by site/scripts/landing-frame.mjs from docs/demo/runs/${runId}; do not edit`,
		run: runId,
		model,
		date,
		command: `zerotrust view runs/${runId} --speed 12`,
		selected,
		candidates,
	};
}

export const serialize = (frame) => JSON.stringify(frame, null, '\t') + '\n';

async function main() {
	const site = join(dirname(fileURLToPath(import.meta.url)), '..');
	const runDir = join(site, '..', 'docs', 'demo', 'runs', RUN);
	const out = join(site, 'src', 'data', 'landing-frame.json');
	const want = serialize(await buildFrame(runDir));

	if (process.argv.includes('--check')) {
		let have = null;
		try {
			have = await readFile(out, 'utf8');
		} catch {
			have = null;
		}
		if (have !== want) {
			fail(
				'site/src/data/landing-frame.json does not match the demo run; ' +
					'run `node scripts/landing-frame.mjs` in site/ and commit the result',
			);
		}
		console.log(`landing frame matches docs/demo/runs/${RUN}`);
	} else {
		try {
			await writeFile(out, want);
		} catch {
			fail('cannot write site/src/data/landing-frame.json');
		}
		console.log(`wrote src/data/landing-frame.json from docs/demo/runs/${RUN}`);
	}
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	try {
		await main();
	} catch (err) {
		console.error(report(err));
		process.exitCode = 1;
	}
}
