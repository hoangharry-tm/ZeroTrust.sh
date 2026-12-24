// Tests for plugins/table-numerals.mjs: run by `npm run build` (prebuild) with
// `node --test`, no dependencies. They pin which cell texts count as numbers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isNumeric } from '../plugins/table-numerals.mjs';

test('numbers, ratios and ranges are numeric', () => {
	for (const t of ['6', '0', '5/6', '1/142', '0.2–0.4', '2-4', 'p=0.242', 'p < 0.05', '−3', '-3', '+12.5%', '11×', '$13.23', '1,234', '1,234,567', '12.5%', '0.0%']) {
		assert.equal(isNumeric(t), true, t);
	}
});

test('dates, chains, loose commas and words are text', () => {
	for (const t of ['2026-12-14', '2026/12/14', '2026-12', '2026/12', '1-2-3', '1,2,3', '1,23', '12,3456', '', '—', 'none', 'n/a', '6 of 9', '0.5 s', '8804f0d', '30m0s', '1e3', '(of 6)', 'ADR 0001', 'v2']) {
		assert.equal(isNumeric(t), false, t);
	}
});
