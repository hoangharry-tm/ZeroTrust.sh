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
//   - the start time must be an RFC 3339 string naming a real calendar
//     time (no 2026-02-30, no T24:00:00) with an offset of at most 23:59,
//     whose UTC date falls in years 0000-9999. This is deliberately
//     stricter than Go's time.Parse, never looser: Go also accepts more
//     than nine fraction digits, a comma before the fraction, single-digit
//     fields and an offset hour of 24 or minute of 60, which this refuses;
//     nothing Go refuses is accepted here;
//   - a candidate ID must be the run ID, "-" and digits, and no two
//     candidates may share an ID or a number; every confirmed ID in
//     run.json must belong to a candidate, and its counts must match;
//   - a raw route field is refused over runfs.MaxRouteRawBytes before it
//     is read at all;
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
// A first word longer than this many bytes is not a method, as
// runfs.MethodField cuts it at MaxMethodBytes and isMethod then fails.
export const MAX_METHOD_BYTES = 40;
// A raw route field (event, run.json or PoC URL) is refused over this many
// UTF-8 bytes before anything else reads it, as runfs.MaxRouteRawBytes caps
// it before CandidateRoute does.
export const MAX_ROUTE_RAW_BYTES = 8 << 10;
// Printable ASCII without space, quotes, angle brackets, ampersand or backtick.
const PLAIN = /^[\x21\x23-\x25\x28-\x3b\x3d\x3f-\x5f\x61-\x7e]+$/;
// RFC 3339 date-time, as Go's time.RFC3339Nano writes it.
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|([+-])(\d{2}):(\d{2}))$/;

// unicode.IsSpace, the set Go's strings.TrimSpace and SplitRoute use. U+FEFF
// is not in it (JavaScript's trim() and \s would take it).
const isGoSpace = (c) =>
	c === 0x20 ||
	(c >= 0x09 && c <= 0x0d) ||
	c === 0x85 ||
	c === 0xa0 ||
	c === 0x1680 ||
	(c >= 0x2000 && c <= 0x200a) ||
	c === 0x2028 ||
	c === 0x2029 ||
	c === 0x202f ||
	c === 0x205f ||
	c === 0x3000;
// strings.TrimSpace, as one linear pass from each end (none of the set is a
// surrogate, so code units suffice).
export const goTrim = (s) => {
	let i = 0;
	let j = s.length;
	while (i < j && isGoSpace(s.charCodeAt(i))) i++;
	while (j > i && isGoSpace(s.charCodeAt(j - 1))) j--;
	return s.slice(i, j);
};

export class FrameError extends Error {}

// A value quoted in an error message: JSON, with everything outside
// printable ASCII escaped, then cut to at most SHOW_MAX characters. The cut
// falls between escaped characters, never inside a \\uXXXX sequence.
export const SHOW_MAX = 80;
export const show = (v) => {
	let j;
	try {
		j = JSON.stringify(v);
	} catch {
		j = undefined;
	}
	if (j === undefined) j = `<${typeof v}>`;
	// One piece per character of the value: a JSON escape stays whole, and a
	// character outside printable ASCII becomes its own \\uXXXX.
	const token = /\\u[0-9a-fA-F]{4}|\\[\s\S]|[\s\S]/g;
	const pieces = [];
	let len = 0;
	let m;
	while (len <= SHOW_MAX && (m = token.exec(j))) {
		const c = m[0].charCodeAt(0);
		const piece = m[0].length > 1 || (c >= 0x20 && c <= 0x7e) ? m[0] : `\\u${c.toString(16).padStart(4, '0')}`;
		pieces.push(piece);
		len += piece.length;
	}
	if (len <= SHOW_MAX && token.lastIndex === 0) return pieces.join('');
	while (len > SHOW_MAX - 3) len -= pieces.pop().length;
	return pieces.join('') + '...';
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
// A raw route field: a string or nothing, within MAX_ROUTE_RAW_BYTES.
const rawRoute = (what, v) => {
	const s = optString(what, v);
	if (Buffer.byteLength(s, 'utf8') > MAX_ROUTE_RAW_BYTES) {
		fail(`${what} is longer than ${MAX_ROUTE_RAW_BYTES} bytes`);
	}
	return s;
};
const count = (what, v) => {
	if (!Number.isInteger(v) || v < 0) fail(`${what} is not a count: ${show(v)}`);
	return v;
};
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);

// run.json records a route with its method ("GET /fetch"); the table shows
// the target alone. Like runfs.SplitRoute, the first word is a method only
// if it is upper-case letters, "-" or "_" with at least one letter, and a
// method with no target names no route. A word over MAX_METHOD_BYTES is
// not a method (it is ASCII if it could be one, so characters are bytes).
export const runRoute = (raw) => {
	const r = goTrim(raw);
	if (!r) return '';
	let k = 0;
	while (k < r.length && !isGoSpace(r.charCodeAt(k))) k++;
	const word = r.slice(0, k);
	const isMethod = word.length <= MAX_METHOD_BYTES && /^[A-Z_-]+$/.test(word) && /[A-Z]/.test(word);
	if (isMethod) return goTrim(r.slice(k));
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
	let p = goTrim(rawRoute(`${rel}: the first PoC request's url`, reqs[0].url));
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
	const t = typeof startedRaw === 'string' ? RFC3339.exec(startedRaw) : null;
	if (!t) fail(`run.json manifest.started is not an RFC 3339 time: ${show(startedRaw)}`);
	// Checked before Date parses it, which would refuse it with no reason.
	if (t[8] !== 'Z' && (Number(t[10]) > 23 || Number(t[11]) > 59)) {
		fail(`run.json manifest.started has an impossible offset: ${show(startedRaw)}`);
	}
	const started = new Date(startedRaw);
	if (Number.isNaN(started.getTime())) fail(`run.json manifest.started is not a valid time: ${show(startedRaw)}`);
	// Date rolls an impossible time over (2026-02-30 becomes March 2,
	// T24:00 the next day); Go's time.Parse refuses it. Shift the instant back
	// to the written offset and require the same fields to come out.
	const offset = t[8] === 'Z' ? 0 : (t[9] === '-' ? -1 : 1) * (Number(t[10]) * 60 + Number(t[11]));
	const local = new Date(started.getTime() + offset * 60000);
	const fields = [local.getUTCFullYear(), local.getUTCMonth() + 1, local.getUTCDate(), local.getUTCHours(), local.getUTCMinutes(), local.getUTCSeconds()];
	if (fields.some((f, i) => f !== Number(t[i + 1]))) {
		fail(`run.json manifest.started is not a real calendar time: ${show(startedRaw)}`);
	}
	// toISOString writes a year outside 0000-9999 with a sign and six
	// digits, so slicing it would give a wrong date.
	const utcYear = started.getUTCFullYear();
	if (utcYear < 0 || utcYear > 9999) {
		fail(`run.json manifest.started falls outside UTC years 0000-9999: ${show(startedRaw)}`);
	}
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
		finals.set(id, rawRoute(`run.json route of ${id}`, c.route));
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

		let route = goTrim(rawRoute(`route of ${id}`, e.route));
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
