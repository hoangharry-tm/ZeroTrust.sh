// Tests for landing-frame.mjs: run by `npm run build` (prebuild) with
// `node --test`, no dependencies. Each planted case copies the committed demo
// run to a temporary directory, plants one bad value, and expects the
// generator to refuse it with a FrameError whose message is printable ASCII
// and names no host path. The cases are the ones two review rounds planted.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
	buildFrame,
	FrameError,
	goTrim,
	report,
	runRoute,
	serialize,
	show,
	RUN,
	CAPS,
	MAX_METHOD_BYTES,
	MAX_ROUTE_RAW_BYTES,
	SHOW_MAX,
} from './landing-frame.mjs';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const fixture = join(site, '..', 'docs', 'demo', 'runs', RUN);
const id = (n) => `${RUN}-${String(n).padStart(3, '0')}`;

const scratch = await mkdtemp(join(tmpdir(), 'landing-frame-test-'));
after(() => rm(scratch, { recursive: true, force: true }));
let serial = 0;

// A copy of the demo run with plant(dir, io) applied.
async function planted(plant) {
	const dir = join(scratch, String(serial++));
	await cp(fixture, dir, { recursive: true });
	const io = {
		run: async (fn) => {
			const p = join(dir, 'run.json');
			const d = JSON.parse(await readFile(p, 'utf8'));
			fn(d);
			await writeFile(p, JSON.stringify(d));
		},
		events: async (fn) => {
			const p = join(dir, 'events.jsonl');
			const es = (await readFile(p, 'utf8')).split('\n').filter(Boolean).map((l) => JSON.parse(l));
			const out = fn(es) ?? es;
			await writeFile(p, out.map((e) => (typeof e === 'string' ? e : JSON.stringify(e))).join('\n') + '\n');
		},
		submitted: (n) => (es) => es.find((e) => e.kind === 'candidate_submitted' && e.candidate_id === id(n)),
		verdict: (n) => (es) => es.find((e) => e.kind === 'oracle_verdict' && e.candidate_id === id(n)),
		dir,
	};
	await plant(io);
	return dir;
}

async function refused(dir, pattern) {
	let err;
	try {
		await buildFrame(dir);
	} catch (e) {
		err = e;
	}
	assert.ok(err instanceof FrameError, `expected a FrameError, got ${err?.name ?? 'success'}`);
	const line = report(err);
	assert.match(line, /^landing-frame: [\u0020-\u007e]+$/, 'the report is one line of printable ASCII');
	assert.ok(!line.includes(scratch) && !/\/(Users|home|private|tmp|var)\//.test(line), 'no host path');
	if (pattern) assert.match(line, pattern);
	return line;
}

const cases = [
	// round 1
	['U+202E in an agent name', async (io) => io.events((es) => { for (const e of es) if (e.agent === 'exploit-ssrf-1') e.agent = 'exploit-ssrf\u202e-1'; }), /agent .*\\u202e/],
	['U+202E in the model', async (io) => io.run((d) => { d.model = 'openai/gpt\u202e-oss-120b'; }), /model .*\\u202e/],
	['markup and a ZWSP in a class', async (io) => io.events((es) => { io.submitted(4)(es).class = '<img src=x>\u200bssti'; }), /class .*\\u200b/],
	['a ZWSP alone in a class', async (io) => io.events((es) => { io.submitted(4)(es).class = 'ss\u200bti'; }), /class/],
	['an unknown verdict', async (io) => { await io.events((es) => { io.verdict(1)(es).verdict = 'maybe'; }); await io.run((d) => { d.confirmed = d.confirmed.filter((c) => c.id !== id(1)); d.confirmed_count = d.confirmed.length; }); }, /unknown verdict "maybe"/],
	['an unknown oracle', async (io) => io.events((es) => { io.verdict(2)(es).oracle = 'oob\u202e'; }), /unknown oracle/],
	['a space and a quote in a route', async (io) => io.events((es) => { io.submitted(3)(es).route = '/fetch "x"'; }), /route of/],
	['an angle bracket in an agent name', async (io) => io.events((es) => { for (const e of es) if (e.agent === 'exploit-authz-5') e.agent = 'exploit-<authz>-5'; }), /agent/],
	// round 2: errors stay ASCII and path-free
	['an OSC escape and U+202E in candidate_count', async (io) => io.run((d) => { d.candidate_count = '\u001b]0;owned\u0007\u202e6'; }), /candidate_count .*\\u001b/],
	['a malformed events line carrying U+202E', async (io) => io.events((es) => [...es, '{"kind":"candidate_submitted","x":"\u202e']), /events\.jsonl line \d+ is not valid JSON/],
	['a malformed run.json', async (io) => writeFile(join(io.dir, 'run.json'), '{"run_id": "\u202e'), /run\.json is not valid JSON/],
	['a non-string event route', async (io) => io.events((es) => { io.submitted(3)(es).route = { x: 1 }; }), /route of .* is not a string/],
	['a non-string agent', async (io) => io.events((es) => { io.submitted(2)(es).agent = 7; }), /agent .* is not a string/],
	['a non-string run.json route', async (io) => io.run((d) => { d.confirmed[0].route = ['GET', '/items']; }), /run\.json route of .* is not a string/],
	['a confirmed list that is not a list', async (io) => io.run((d) => { d.confirmed = { id: id(1) }; }), /confirmed is not a list/],
	['a missing pocs file', async (io) => rm(join(io.dir, 'pocs', `${id(1)}.json`)), /cannot read pocs\//],
	['a JSONL line that is not an object', async (io) => io.events((es) => [...es, '[1,2]']), /is not an object/],
	// round 2: IDs
	['an alias ID -6.0', async (io) => io.events((es) => { io.submitted(6)(es).candidate_id = `${RUN}-6.0`; }), /is not .*<digits>/],
	['an alias ID -0x6', async (io) => io.events((es) => { io.submitted(6)(es).candidate_id = `${RUN}-0x6`; }), /is not .*<digits>/],
	['an alias ID -6e0', async (io) => io.events((es) => { io.submitted(6)(es).candidate_id = `${RUN}-6e0`; }), /is not .*<digits>/],
	['a candidate submitted twice', async (io) => io.events((es) => [...es, { ...io.submitted(6)(es) }]), /submitted twice/],
	['two IDs with the same number', async (io) => io.events((es) => [...es, { ...io.submitted(6)(es), candidate_id: `${RUN}-6` }, { ...io.verdict(6)(es), candidate_id: `${RUN}-6` }]), /repeats candidate number 6/],
	['a confirmed ID with no candidate', async (io) => io.run((d) => { d.confirmed.push({ ...d.confirmed[0], id: id(7) }); d.confirmed_count += 1; }), /no such candidate/],
	['confirmed_count that disagrees with the list', async (io) => io.run((d) => { d.confirmed_count = 5; }), /confirmed_count is 5/],
	// nits
	['a start time that is not RFC 3339', async (io) => io.run((d) => { d.manifest.started = 'Dec 14 2026 01:37'; }), /RFC 3339/],
	['a numeric start time', async (io) => io.run((d) => { d.manifest.started = 1765694260; }), /RFC 3339/],
	['a route over the cap', async (io) => io.events((es) => { io.submitted(3)(es).route = '/' + 'a'.repeat(CAPS.route); }), /longer than 512/],
	['a model over the cap', async (io) => io.run((d) => { d.model = 'm'.repeat(CAPS.model + 1); }), /longer than/],
	['an agent over the cap', async (io) => io.events((es) => { for (const e of es) if (e.agent === 'exploit-ssti-3') e.agent = 'exploit-' + 's'.repeat(CAPS.agent); }), /longer than/],
	['a class over the cap', async (io) => io.events((es) => { io.submitted(4)(es).class = 's'.repeat(CAPS.class + 1); }), /longer than/],
	['a route led by U+FEFF', async (io) => io.events((es) => { io.submitted(3)(es).route = '\ufeff/fetch'; }), /route of .*\\ufeff/],
	// round 3
	['a negative candidate_count', async (io) => io.run((d) => { d.candidate_count = -1; }), /candidate_count is not a count: -1/],
	['a negative confirmed_count', async (io) => io.run((d) => { d.confirmed_count = -6; }), /confirmed_count is not a count: -6/],
	['a backtick in a class', async (io) => io.events((es) => { io.submitted(4)(es).class = 'ss`ti'; }), /class .* not plain printable ASCII/],
	['February 30th', async (io) => io.run((d) => { d.manifest.started = '2026-02-30T01:37:40-05:00'; }), /not a real calendar time/],
	['hour 24', async (io) => io.run((d) => { d.manifest.started = '2026-12-14T24:00:00Z'; }), /not a real calendar time|not a valid time/],
	['April 31st with a fraction', async (io) => io.run((d) => { d.manifest.started = '2026-04-31T06:37:40.859221Z'; }), /not a real calendar time/],
	['minute 60', async (io) => io.run((d) => { d.manifest.started = '2026-12-14T01:60:40Z'; }), /not a real calendar time|not a valid time/],
	['an offset of +24:00', async (io) => io.run((d) => { d.manifest.started = '2026-12-14T01:37:40+24:00'; }), /has an impossible offset/],
	['an offset of -23:60', async (io) => io.run((d) => { d.manifest.started = '2026-12-14T01:37:40-23:60'; }), /has an impossible offset/],
	// round 4
	['a UTC instant before year 0000', async (io) => io.run((d) => { d.manifest.started = '0000-01-01T00:00:00+01:00'; }), /outside UTC years 0000-9999/],
	['a UTC instant after year 9999', async (io) => io.run((d) => { d.manifest.started = '9999-12-31T23:59:59-01:00'; }), /outside UTC years 0000-9999/],
	['a raw route of 8193 bytes', async (io) => io.events((es) => { io.submitted(3)(es).route = '/' + 'a'.repeat(MAX_ROUTE_RAW_BYTES); }), /route of .* is longer than 8192 bytes/],
	// 4097 two-byte characters: under the cap in UTF-16 units, over it in bytes.
	['a multibyte raw route over the cap in bytes only', async (io) => io.events((es) => { io.submitted(3)(es).route = '\u00e9'.repeat(MAX_ROUTE_RAW_BYTES / 2 + 1); }), /route of .* is longer than 8192 bytes/],
	// Exactly at the raw cap the raw check passes; the 512-character cap refuses.
	['a raw route of exactly 8192 bytes, by the route cap', async (io) => io.events((es) => { io.submitted(3)(es).route = '/' + 'a'.repeat(MAX_ROUTE_RAW_BYTES - 1); }), /route of .* is longer than 512 characters/],
	['a multibyte raw route of exactly 8192 bytes, by the route cap', async (io) => io.events((es) => { io.submitted(3)(es).route = '\u00e9'.repeat(MAX_ROUTE_RAW_BYTES / 2); }), /route of .* is longer than 512 characters/],
	// The NaN guard: month 13 never parses, so it must be refused as invalid,
	// before the calendar round trip could see it.
	['month 13', async (io) => io.run((d) => { d.manifest.started = '2026-13-01T00:00:00Z'; }), /is not a valid time/],
	['a run.json route over the raw cap', async (io) => io.run((d) => { d.confirmed[0].route = 'GET /' + 'a'.repeat(MAX_ROUTE_RAW_BYTES); }), /longer than 8192 bytes/],
	['a PoC url over the raw cap', async (io) => {
		const p = join(io.dir, 'pocs', `${id(1)}.json`);
		const poc = JSON.parse(await readFile(p, 'utf8'));
		poc.poc.requests[0].url = '/' + 'a'.repeat(MAX_ROUTE_RAW_BYTES);
		await writeFile(p, JSON.stringify(poc));
	}, /url is longer than 8192 bytes/],
];

for (const [name, plant, pattern] of cases) {
	test(`refuses ${name}`, async (t) => t.diagnostic(await refused(await planted(plant), pattern)));
}

test('the committed frame is what the committed run gives', async () => {
	const want = await readFile(join(site, 'src', 'data', 'landing-frame.json'), 'utf8');
	assert.equal(serialize(await buildFrame(fixture)), want);
});

test('start times at the edges of years 0000 and 9999 are accepted', async () => {
	for (const [started, date] of [['0000-01-01T00:00:00Z', '0000-01-01'], ['9999-12-31T23:59:59Z', '9999-12-31'], ['0000-01-01T00:30:00+00:30', '0000-01-01']]) {
		const dir = await planted((io) => io.run((d) => { d.manifest.started = started; }));
		assert.equal((await buildFrame(dir)).date, date);
	}
});

test('a route missing from the event comes from run.json', async () => {
	const dir = await planted((io) => io.events((es) => { delete io.submitted(3)(es).route; }));
	const c = (await buildFrame(dir)).candidates.find((k) => k.id === 3);
	assert.deepEqual([c.route, c.routeFrom], ['/fetch', 'run.json']);
});

test('routes taken from the PoC request are marked as such', async () => {
	const f = await buildFrame(fixture);
	assert.deepEqual(f.candidates.filter((k) => k.routeFrom === 'poc').map((k) => k.id), [1, 2, 5]);
});

test('run.json routes split as runfs.SplitRoute splits them', () => {
	assert.equal(runRoute('GET /fetch'), '/fetch');
	assert.equal(runRoute('GET'), '');
	assert.equal(runRoute('- /fetch'), '- /fetch'); // "-" has no letter: not a method
	assert.equal(runRoute('/fetch'), '/fetch');
	assert.equal(runRoute('  POST   /api/x '), '/api/x');
	assert.equal(runRoute('\ufeffGET /x'), '\ufeffGET /x'); // U+FEFF is not trimmed
	// A method word is at most MAX_METHOD_BYTES, as runfs.MethodField cuts it.
	assert.equal(runRoute('A'.repeat(MAX_METHOD_BYTES) + ' /x'), '/x');
	assert.equal(runRoute('A'.repeat(MAX_METHOD_BYTES + 1) + ' /x'), 'A'.repeat(MAX_METHOD_BYTES + 1) + ' /x');
});

test('a 1 MB whitespace route is refused in well under a second', async () => {
	const dir = await planted((io) => io.events((es) => { io.submitted(3)(es).route = ' '.repeat(1 << 20) + '/fetch'; }));
	const t0 = performance.now();
	await refused(dir, /route of .* is longer than 8192 bytes/);
	assert.ok(performance.now() - t0 < 250, `took ${Math.round(performance.now() - t0)} ms`);
});

test('goTrim and runRoute are linear on long whitespace', () => {
	const t0 = performance.now();
	assert.equal(goTrim(' '.repeat(1e6)), '');
	assert.equal(goTrim('a' + ' '.repeat(1e6) + 'b'), 'a' + ' '.repeat(1e6) + 'b');
	assert.equal(goTrim('\u3000x\u2028'), 'x');
	assert.equal(runRoute('GET' + ' '.repeat(1e6) + '/x'), '/x');
	assert.ok(performance.now() - t0 < 250, `took ${Math.round(performance.now() - t0)} ms`);
});

test('show caps a quoted value after escaping, never inside an escape', () => {
	const exact = 'a'.repeat(SHOW_MAX - 2); // with its quotes, exactly SHOW_MAX
	assert.equal(show(exact), JSON.stringify(exact));
	for (const v of ['\u202e'.repeat(100), 'a\u202e'.repeat(100), 'a'.repeat(1000), 'ab\u0000'.repeat(50), 'x"\\'.repeat(60)]) {
		const s = show(v);
		assert.ok(s.length <= SHOW_MAX, `${s.length} > ${SHOW_MAX}`);
		assert.match(s, /^[\u0020-\u007e]+$/);
		assert.ok(s.endsWith('...'));
		// What precedes "..." is whole characters and whole \uXXXX escapes.
		assert.match(s.slice(0, -3), /^"(?:[^\\]|\\u[0-9a-f]{4}|\\["\\/bfnrt])*$/);
	}
});

test('report never repeats an unexpected error message', () => {
	const e = new TypeError(`cannot read ${scratch}/x \u202e`);
	assert.equal(report(e), 'landing-frame: unexpected TypeError; nothing was written');
});

test('the CLI check passes on the committed run', () => {
	const r = spawnSync(process.execPath, [join(site, 'scripts', 'landing-frame.mjs'), '--check'], { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr);
	assert.match(r.stdout, /^landing frame matches docs\/demo\/runs\//);
});
