// A human-readable view of the OpenAPI definition for the developer portal: overview, authentication, an index of operations, every operation
// with its parameters, request body and responses, the schemas, and the full YAML in a code box with a download link.
// Everything comes from the same definition the file is generated from, so the page cannot disagree with the download.
import { esc } from "../src/admin/ui.js";
import { callout, code, method, slug, tbl, type Cell } from "./portal-kit.js";

type J = { [k: string]: unknown };
const obj = (v: unknown): J => (v && typeof v === "object" && !Array.isArray(v) ? (v as J) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");
/** Escaped text with `code` spans turned into <code> (the definition's descriptions use backticks). */
const rich = (t: string): string => t.split("`").map((part, i) => (i % 2 === 1 ? `<code>${esc(part)}</code>` : esc(part))).join("");
const METHODS = ["get", "post", "put", "patch", "delete"];

const deref = (spec: J, node: unknown): J => {
  const n = obj(node); const r = str(n["$ref"]);
  if (!r.startsWith("#/")) return n;
  let cur: unknown = spec; for (const k of r.slice(2).split("/")) cur = obj(cur)[k];
  return obj(cur);
};
const refName = (node: unknown): string => str(obj(node)["$ref"]).split("/").pop() ?? "";

/** The type of a schema as a reader would say it ("string", "array of string", "Problem"). */
function typeOf(sc: J): string {
  if (sc["$ref"]) return refName(sc);
  if (Array.isArray(sc["enum"]) && !sc["type"]) return "enum";
  if (sc["type"] === "array") return `array of ${typeOf(obj(sc["items"])) || "any"}`;
  return str(sc["type"]) || (sc["oneOf"] || sc["anyOf"] ? "one of several" : "object");
}
/** The rules a schema imposes, in words. */
function rulesOf(sc: J): string {
  const out: string[] = []; const items = obj(sc["items"]);
  if (Array.isArray(sc["enum"])) out.push(`one of ${sc["enum"].map(String).join(", ")}`);
  if (Array.isArray(items["enum"])) out.push(`each one of ${items["enum"].map(String).join(", ")}`);
  if (sc["pattern"]) out.push(`pattern ${str(sc["pattern"])}`);
  if (sc["format"]) out.push(`format ${str(sc["format"])}`);
  if (sc["minimum"] !== undefined || sc["maximum"] !== undefined) out.push(`${str(sc["minimum"]) || "…"} to ${str(sc["maximum"]) || "…"}`);
  if (sc["minLength"] !== undefined || sc["maxLength"] !== undefined) out.push(`length ${str(sc["minLength"]) || "0"} to ${str(sc["maxLength"]) || "…"}`);
  if (sc["minItems"] !== undefined || sc["maxItems"] !== undefined) out.push(`${str(sc["minItems"]) || "0"} to ${str(sc["maxItems"]) || "…"} items`);
  if (sc["uniqueItems"] === true) out.push("no duplicates");
  if (sc["additionalProperties"] === false) out.push("no other fields");
  if (sc["description"]) out.push(str(sc["description"]));
  return out.join("; ");
}
/** A table of a schema's fields, with a line for "at least one of" when the schema asks for it. */
function schemaTable(spec: J, sc0: unknown): string {
  const sc = deref(spec, sc0); const props = obj(sc["properties"]); const required = new Set(arr(sc["required"]).map(String));
  const keys = Object.keys(props);
  if (keys.length === 0) return `<p>${esc(str(sc["description"]) || `A value of type ${typeOf(sc)}.`)}</p>`;
  const rows: Cell[][] = keys.map((k) => { const v = deref(spec, props[k]); return [{ html: `<code>${esc(k)}</code>` }, typeOf(obj(props[k]).$ref ? obj(props[k]) : v), required.has(k) ? "yes" : "no", { html: rich(rulesOf(v)) }]; });
  const any = arr(sc["anyOf"]).map((x) => arr(obj(x)["required"]).map(String)).flat();
  return tbl(["Field", "Type", "Required", "Rules"], rows) + (any.length ? `<p>At least one of these must be present: ${any.map((k) => `<code>${esc(k)}</code>`).join(", ")}.</p>` : "");
}

const GROUPS: Array<{ title: string; test: (p: string) => boolean; blurb: string }> = [
  { title: "Token and keys", test: (p) => p.startsWith("/oauth") || p.startsWith("/.well-known"), blurb: "Obtain a short-lived access token and read the platform's token-verification keys." },
  { title: "Consent", test: (p) => p.startsWith("/v1/consents"), blurb: "Register, read and revoke the consent or lawful-basis reference that every signal request must cite." },
  { title: "Signals", test: (p) => p.startsWith("/v1/signals/"), blurb: "Ask a narrow question about a number. Answers are four-state: TRUE, FALSE, UNAVAILABLE or NOT_SUPPORTED." },
  { title: "Statements", test: (p) => p.startsWith("/v1/statements"), blurb: "Your settlement statements: usage and totals per period." },
];
export const openApiActions = `<p class="actions"><a class="btn primary" href="/openapi.yaml" download="openapi.yaml">Download openapi.yaml</a><a class="btn" href="#full-definition">View the full YAML on this page</a></p>`;
const opHeading = (m: string, path: string) => `${m.toUpperCase()} ${path}`;

/** The body of the OpenAPI page (the page wrapper adds the title, menu and footer). */
export function openApiBody(specIn: unknown, yaml: string): string {
  const spec = obj(specIn); const info = obj(spec["info"]); const paths = obj(spec["paths"]); const comps = obj(spec["components"]);
  const ops = Object.entries(paths).flatMap(([path, item]) => Object.entries(obj(item)).filter(([m]) => METHODS.includes(m)).map(([m, op]) => ({ path, m, op: obj(op) })));
  const lines = yaml.split("\n").length - 1;


  // Overview
  const servers = arr(spec["servers"]).map((s) => obj(s));
  const overview = `<h2>Overview</h2>${tbl(["Property", "Value"], [
    ["Title", str(info["title"])], ["API version", str(info["version"])], ["OpenAPI version", str(spec["openapi"])],
    ["Operations", `${ops.length} operations in ${GROUPS.length} groups`], ["Format", `OpenAPI definition, YAML, ${lines} lines (download or view below)`],
  ])}${str(info["description"]).split("\n\n").filter(Boolean).map((p) => `<p>${rich(p)}</p>`).join("")}${servers.length ? `<h3>Servers</h3>${tbl(["URL", "Description"], servers.map((s) => [{ html: `<code>${esc(str(s["url"]))}</code>` }, str(s["description"])]))}` : ""}`;

  // Authentication
  const schemes = obj(comps["securitySchemes"]);
  const auth = `<h2>Authentication</h2><p>Every request is authenticated more than one way. The schemes named in each operation below are:</p>${tbl(["Scheme", "Type", "What it means"], Object.entries(schemes).map(([k, v]) => { const sc = obj(v); return [{ html: `<code>${esc(k)}</code>` }, [str(sc["type"]), str(sc["scheme"])].filter(Boolean).join(" "), { html: rich(str(sc["description"])) }]; }))}<p>Every state-changing request and every signal request also carries an <code>X-Request-Signature</code> header; the guide shows how to build one: <a href="/authentication">Authentication and request signing</a>.</p>`;

  // Index of operations
  const index = `<h2>Operations at a glance</h2>${tbl(["Method", "Path", "What it does"], ops.map(({ path, m, op }) => [method(m.toUpperCase()), { html: `<a href="#${slug(opHeading(m, path))}"><code>${esc(path)}</code></a>` }, str(op["summary"])]))}`;

  // Operations, grouped
  const opHtml = ({ path, m, op }: (typeof ops)[number]): string => {
    const sec = arr(op["security"]).flatMap((x) => Object.keys(obj(x)));
    const params = arr(op["parameters"]).map((x) => deref(spec, x));
    const rb = obj(op["requestBody"]); const media = obj(obj(rb["content"]));
    const responses = Object.entries(obj(op["responses"]));
    const mediaType = Object.keys(media)[0];
    const reqSchema = mediaType ? obj(media[mediaType])["schema"] : undefined;
    return `<h3>${esc(opHeading(m, path))}</h3><p class="op-meta">${method(m.toUpperCase()).html}<code>${esc(path)}</code><span>Operation <code>${esc(str(op["operationId"]))}</code></span>${sec.length ? `<span>Requires ${sec.map((x) => `<code>${esc(x)}</code>`).join(" + ")}</span>` : "<span>No authentication scheme required</span>"}</p>`
      + `<p><b>${esc(str(op["summary"]))}</b></p>${op["description"] ? `<p>${rich(str(op["description"]))}</p>` : ""}`
      + (params.length ? `<h4 class="sub-h">Parameters</h4>${tbl(["Name", "In", "Required", "Description"], params.map((q) => [{ html: `<code>${esc(str(q["name"]))}</code>` }, str(q["in"]), q["required"] === true ? "yes" : "no", { html: rich(str(q["description"])) }]))}` : "")
      + (mediaType ? `<h4 class="sub-h">Request body</h4><p>Content type <code>${esc(mediaType)}</code>${rb["required"] === true ? ", required" : ""}.</p>${schemaTable(spec, reqSchema)}` : "")
      + `<h4 class="sub-h">Responses</h4>${tbl(["Status", "Meaning", "Body"], responses.map(([code, r]) => { const rr = deref(spec, r); const c = obj(rr["content"]); const mt = Object.keys(c)[0]; const sch = mt ? obj(c[mt])["schema"] : undefined; return [{ html: `<code>${esc(code)}</code>` }, { html: rich(str(rr["description"])) }, mt ? { html: `<code>${esc(mt)}</code>${sch ? ` <span class="muted">${esc(refName(sch) || typeOf(obj(sch)))}</span>` : ""}` } : "none"]; }))}`;
  };
  const groups = GROUPS.map((g) => { const list = ops.filter((o) => g.test(o.path)); return list.length ? `<h2>${esc(g.title)}</h2><p>${esc(g.blurb)}</p>${list.map(opHtml).join("")}` : ""; }).join("");

  // Schemas
  const schemas = Object.entries(obj(comps["schemas"]));
  const schemaHtml = `<h2>Schemas</h2><p>The shared data shapes the operations above refer to.</p>${schemas.map(([name, sc]) => `<h3>${esc(name)}</h3>${schemaTable(spec, sc)}`).join("")}`;

  const full = `<h2 id="full-definition-heading">Full definition</h2><p>The complete machine-readable definition, exactly as served for tools and code generators.</p>${openApiActions}<details class="code-box" id="full-definition"><summary>Show the full YAML (${lines} lines)</summary>${code(yaml)}</details>`;

  return `${callout("info", "Sandbox definition", `<p>This definition describes the sandbox reference implementation. The server address is a placeholder: the participant mutual-TLS endpoint is not hosted on this site.</p>`)}${overview}${auth}${index}${groups}${schemaHtml}${full}`;
}
