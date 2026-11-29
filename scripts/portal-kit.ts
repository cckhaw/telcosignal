// Small HTML helpers shared by the portal pages. Everything is escaped; nothing here emits script, inline style or an external resource.
import { esc } from "../src/admin/ui.js";

/** Visible text of an HTML fragment: everything outside <...> (a character scan, not a regex, so nothing half-stripped can survive). */
export const plain = (html: string): string => { let out = "", inTag = false; for (const ch of html) { if (ch === "<") inTag = true; else if (ch === ">") inTag = false; else if (!inTag) out += ch; } return out; };
export const slug = (t: string) => plain(t).replace(/&[a-z#0-9]+;/g, " ").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "section";
export const code = (s: string) => `<pre><code>${esc(s)}</code></pre>`;
export type Cell = string | { html: string };
const cell = (c: Cell) => (typeof c === "string" ? esc(c) : c.html);
/** A responsive table: scrolls sideways inside its wrapper on mid-size screens and becomes a stack of labelled cards on phones (each cell carries its column name). */
export const tbl = (head: string[], rows: Cell[][]) => `<div class="table-wrap" role="region" aria-label="Table, scrolls sideways if needed" tabindex="0"><table><thead><tr>${head.map((x) => `<th scope="col">${esc(x)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td data-label="${esc(head[i] ?? "")}">${cell(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
export const method = (m: string) => ({ html: `<span class="method ${esc(m.toLowerCase())}">${esc(m)}</span>` });
export const callout = (kind: "info" | "warn" | "danger", title: string, body: string) => `<div class="callout ${kind}" role="note"><p class="callout-title">${esc(title)}</p>${body}</div>`;
