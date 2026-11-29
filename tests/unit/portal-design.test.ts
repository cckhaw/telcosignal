import { describe, it, expect, beforeAll } from "vitest";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildPortal } from "../../scripts/build-portal.js";

// The developer portal is a documentation site, not a page: layered navigation that works without JavaScript, usable on a phone and a tablet,
// accessible, and still inside the strict content security policy (no script, no inline style, no external resource).
let dir = "";
const html = (f: string) => readFileSync(join(dir, f), "utf8");
const pages = () => readdirSync(dir).filter((f) => f.endsWith(".html"));
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), "portal-design-")); buildPortal(dir); });

describe("portal structure and navigation", () => {
  it("every page has the landmarks, skip link, one h1, the sandbox notice and a language", () => {
    for (const f of pages()) {
      const t = html(f);
      expect(t, f).toContain('<html lang="en"'); expect(t, f).toContain('name="viewport" content="width=device-width,initial-scale=1"');
      for (const tag of ["<header", "<main", "<footer", '<nav class="topnav"', '<aside class="sidebar"', 'class="skip" href="#main"', 'id="main"']) expect(t, `${f} ${tag}`).toContain(tag);
      expect(t.match(/<h1[ >]/g)?.length, f).toBe(1); expect(t, f).toContain("NOT approved for live data");
    }
  });
  it("three navigation layers: header sections, a grouped sidebar with every page, breadcrumbs and an on-page list", () => {
    for (const f of pages()) {
      const t = html(f);
      for (const s of ["Documentation", "API reference", "Support"]) expect(t, `${f} header ${s}`).toMatch(new RegExp(`<nav class="topnav"[\\s\\S]*>${s}</a>`));
      for (const p of ['href="/authentication"', 'href="/sandbox"', 'href="/signals"', 'href="/openapi"', 'href="/errors"', 'href="/versions"', 'href="/support"']) expect(t.split('<main')[0] ?? "", `${f} sidebar ${p}`).toContain(p);
      expect(t, f).toContain('aria-label="Breadcrumb"');
      if (f !== "404.html") expect((t.split('<main')[0] ?? "").match(/aria-current="page"/g)?.length, `${f} exactly one current page in the sidebar`).toBe(1);
    }
    expect(html("signals.html")).toContain('class="toc"'); expect(html("signals.html")).toContain('class="toc-inline"');
  });
  it("the mobile and tablet menu is a CSS-only drawer: a labelled checkbox, no script, no inline style", () => {
    for (const f of pages()) {
      const t = html(f);
      expect(t, f).toMatch(/<input type="checkbox" id="nav-toggle" class="nav-toggle" aria-label="[^"]+">/); expect(t, f).toContain('<label for="nav-toggle" class="menu-button">'); expect(t, f).toContain('class="scrim"');
      expect(t, f).not.toMatch(/<script|\sstyle=|\son\w+=/i);
    }
  });
  it("headings have unique ids, every on-page link and in-page anchor resolves, and no link is nested in a link", () => {
    for (const f of pages()) {
      const t = html(f);
      const ids = [...t.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!); expect(new Set(ids).size, `${f} duplicate ids`).toBe(ids.length);
      for (const m of t.matchAll(/href="#([^"]+)"/g)) if (m[1] !== "main") expect(ids, `${f} #${m[1]}`).toContain(m[1]); else expect(ids).toContain("main");
      expect(t, f).not.toMatch(/<a [^>]*>(?:(?!<\/a>)[\s\S])*<a /);
    }
  });
  it("home page cards link to anchors that exist on the signals page, and previous/next links walk every page in order", () => {
    const sig = html("signals.html"); const home = html("index.html");
    const targets = [...((home.split("<main")[1] ?? "").split("</main>")[0] ?? "").matchAll(/href="\/signals#([^"]+)"/g)].map((m) => m[1]!); expect(targets.length).toBe(8);
    for (const id of targets) expect(sig).toContain(`id="${id}"`);
    const order = ["index.html", "authentication.html", "sandbox.html", "signals.html", "openapi.html", "errors.html", "versions.html", "support.html"];
    const url = (f: string) => (f === "index.html" ? "/" : `/${f.replace(".html", "")}`);
    order.forEach((f, i) => { const t = html(f); if (i > 0) expect(t, f).toContain(`class="prev" href="${url(order[i - 1]!)}"`); if (i < order.length - 1) expect(t, f).toContain(`class="next" href="${url(order[i + 1]!)}"`); });
  });
  it("the menu has titled groups with all eight signals listed flat under Signals, and every menu link to a page section resolves", () => {
    const side = (f: string) => (html(f).split("<main")[0] ?? "");
    for (const f of pages()) {
      const t = side(f);
      expect(t, f).toContain('<p class="group-label">Getting started</p>');      // the first group is a labelled list, the others collapse
      for (const g of ["Signals", "API", "API reference", "Support"]) expect(t, `${f} group ${g}`).toContain(`<summary>${g}</summary>`);
      expect(t, `${f} flat menu`).not.toContain('class="sub"');
    }
    const idsOf = (page: string) => new Set([...html(page).matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!));
    for (const m of side("index.html").matchAll(/href="\/([a-z]*)#([^"]+)"/g)) expect(idsOf(m[1] ? `${m[1]}.html` : "index.html"), `/${m[1]}#${m[2]}`).toContain(m[2]);
    expect([...side("index.html").matchAll(/href="\/signals#/g)].length).toBe(8);
  });
  it("the home page leads with the title, a banner and one flat list of signal cards", () => {
    const home = html("index.html");
    expect(home).toContain('class="hero"'); expect(home).toContain('class="banner"'); expect(home).not.toMatch(/Launch signals|Second-wave/i);
    expect((home.match(/class="service"/g) ?? []).length).toBe(8);
  });
  it("the OpenAPI page is a readable reference with the full YAML as a download and in a code box (not raw YAML)", () => {
    const t = html("openapi.html"); const yaml = readFileSync(join(dir, "openapi.yaml"), "utf8");
    expect(t).toContain('href="/openapi.yaml" download="openapi.yaml"'); expect(t).toContain('<details class="code-box" id="full-definition">');
    for (const path of yaml.match(/^ {2}\/[^\n]*(?=:$)/gm)?.map((x) => x.trim()) ?? []) expect(t, path).toContain(path);      // every operation in the definition is on the page
    for (const h of ["Overview", "Authentication", "Operations at a glance", "Signals", "Schemas", "Full definition"]) expect(t, h).toContain(`>${h}<`);
    for (const m of ["POST /v1/signals/sim-swap/check", "GET /v1/statements", "POST /oauth/token"]) expect(t, m).toContain(`<h3 id="${m.toLowerCase().replace(/[^a-z0-9]+/g, "-")}">`);
    expect(t).toContain("Request body"); expect(t).toContain("Responses"); expect(t).toContain("mutualTLS");
    expect((t.split("</main>")[0] ?? "").replace(/<pre>[\s\S]*?<\/pre>/g, "")).not.toMatch(/^openapi: 3\.1\.0/m);        // the YAML appears only inside the code box
  });
  it("tables carry column names on every cell (the phone layout stacks them) and scope on headers; wide tables and code scroll instead of overflowing", () => {
    for (const f of pages()) for (const tb of html(f).match(/<table>[\s\S]*?<\/table>/g) ?? []) {
      expect(tb, f).toContain('scope="col"'); const cells = tb.match(/<td /g)?.length ?? 0; expect(tb.match(/<td data-label="[^"]+">/g)?.length ?? 0, f).toBe(cells);
    }
    expect(html("errors.html")).toContain('class="table-wrap"'); expect(html("errors.html")).toContain('tabindex="0"');
  });
  it("a 404 page and an icon exist, and the icon is the only image", () => {
    expect(readdirSync(dir)).toEqual(expect.arrayContaining(["404.html", "favicon.svg"])); expect(readFileSync(join(dir, "favicon.svg"), "utf8")).not.toMatch(/<script|href=|xlink/i);
    for (const f of pages()) expect(html(f), f).not.toMatch(/<img /);
  });
});

describe("portal stylesheet", () => {
  it("is responsive for phone, tablet and desktop, respects the reader's preferences, and loads nothing external", () => {
    const css = readFileSync(join(dir, "style.css"), "utf8");
    for (const bp of ["640px", "768px", "1024px", "1280px"]) expect(css, bp).toContain(`min-width: ${bp}`);
    for (const q of ["prefers-reduced-motion: reduce", "@media print", ":focus-visible", "max-width: 639.98px"]) expect(css, q).toContain(q);
    expect(css).not.toMatch(/@import|url\(\s*["']?(https?:)?\/\//i); expect(css).not.toMatch(/\bexpression\(|javascript:/i);
    expect(css).toMatch(/\.nav-toggle:checked ~ \.layout \.sidebar/);
  });
  it("is light mode only: no dark-mode rules, and every page declares a light colour scheme", () => {
    const css = readFileSync(join(dir, "style.css"), "utf8");
    expect(css).not.toMatch(/prefers-color-scheme\s*:\s*dark/i); expect(css).toMatch(/color-scheme:\s*light\s*;/); expect(css).not.toMatch(/color-scheme:\s*light dark/);
    for (const f of pages()) { expect(html(f), f).toContain('<meta name="color-scheme" content="light">'); expect(html(f), f).not.toContain("light dark"); }
  });
});
