// Mark the numeric columns of Markdown tables, and give every header cell its
// scope.
//
// The house style sets table data values in Plex Mono with tabular figures,
// right-aligned, so digits line up (theme.css, ".num"). Most tables here are
// text, though: a flag and its meaning, a package and what it does. So the
// markup says which columns are numeric, and the CSS acts on that alone.
//
// A column is numeric when every body cell below its header is a number or a
// dash placeholder and at least one is a number. A number is digits with an
// optional sign, "$", decimal part, "%" or "×", and thousands commas only in
// groups of exactly three ("1,234", not "1,2,3"); a "p=" prefix; and one
// range or ratio of two such numbers, joined by "/", "–" or "-" ("5/6",
// "0.2–0.4"). Anything chained ("1-2-3") or shaped like a date that starts
// with a four-digit year ("2026-12-14", "2026/12") is text. A two-part value
// such as "12-14" cannot be told from a range and is read as one. One cell of
// text ("none", "n/a", "6 of 9") keeps the whole column as text, because a
// column that is right-aligned in part reads worse than either alignment. The
// first column names the row (a flag, a status, a mode), so it is never
// numeric. A numeric column's header takes the same class so it aligns with
// its numbers.
import { defineHastPlugin } from 'satteri';

const NUMBER = String.raw`[+−-]?\$?×?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?%?×?`;
const NUMERIC = new RegExp(
	String.raw`^(?!\d{4}[-/]\d)(?:p\s*[=<>≤≥]\s*)?${NUMBER}(?:\s*[/–−-]\s*${NUMBER})?$`,
);
/** @param {string} text a trimmed cell's text */
export const isNumeric = (text) => NUMERIC.test(text);
const PLACEHOLDER = '—';

const cellsOf = (row) => (row.children ?? []).filter((c) => c.type === 'element' && (c.tagName === 'td' || c.tagName === 'th'));
const rowsOf = (section) => (section.children ?? []).filter((r) => r.type === 'element' && r.tagName === 'tr');

export function tableNumerals() {
	return defineHastPlugin({
		name: 'zerotrust-table-numerals',
		element: {
			filter: ['table'],
			visit(table, ctx) {
				const sections = (table.children ?? []).filter((c) => c.type === 'element');
				const head = sections.find((s) => s.tagName === 'thead');
				const body = sections.find((s) => s.tagName === 'tbody');
				const headCells = head ? rowsOf(head).flatMap(cellsOf) : [];
				for (const th of headCells) ctx.setProperty(th, 'scope', 'col');
				if (!body) return;

				const rows = rowsOf(body).map(cellsOf);
				const columns = headCells.length;
				const klass = ['num'];
				for (let i = 1; i < columns; i++) {
					const cells = rows.map((r) => r[i]);
					if (cells.length === 0 || cells.some((c) => c === undefined)) continue;
					const texts = cells.map((c) => ctx.textContent(c).trim());
					const numbers = texts.filter((t) => isNumeric(t)).length;
					const dashes = texts.filter((t) => t === PLACEHOLDER).length;
					if (numbers === 0 || numbers + dashes !== texts.length) continue;
					for (const c of cells) ctx.setProperty(c, 'className', klass);
					ctx.setProperty(headCells[i], 'className', klass);
				}
			},
		},
	});
}
