// M10 VAPT: the admin portal walked route by route. Every route (read from the server's own inventory, so a new route cannot be forgotten) is tried
// signed-out and as every role: it must refuse the wrong role, refuse a state change without the CSRF token and the same-origin header, and never
// answer 5xx or reflect markup. This is the access-control matrix, generated rather than hand-written.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { request } from "undici";
import { startHarness, type Harness } from "../helpers/harness.js";
import { startAdmin, type Admin, type Session } from "../helpers/admin-harness.js";

let h: Harness, a: Admin;
const USERS = ["alice", "bob", "olivia", "ian", "fiona", "sam", "banker-a", "banker-b"] as const;
const S: Record<string, Session> = {};
interface RouteRow { method: string; path: string; roles: readonly string[] }
let routes: RouteRow[] = [];
const ROLE: Record<string, string> = { alice: "platform_admin", bob: "platform_admin", olivia: "operations", ian: "integration_engineer", fiona: "finance", sam: "security_auditor", "banker-a": "bank_user", "banker-b": "bank_user" };
const UUID = "123e4567-e89b-42d3-a456-426614174000";
const fill = (p: string) => p.replace(/:[a-z]+/g, UUID);

beforeAll(async () => {
  h = await startHarness(); a = await startAdmin(h);
  for (const u of USERS) S[u] = await a.login(u);
  routes = (a.app as unknown as { routeRoles: RouteRow[] }).routeRoles;
});
afterAll(async () => { await a.stop(); await h.stop(); });

describe("the route inventory", () => {
  it("covers the whole portal (38 routes) and every route names at least one role", () => {
    expect(routes.length).toBeGreaterThanOrEqual(38);
    for (const r of routes) expect(r.roles.length, `${r.method} ${r.path}`).toBeGreaterThan(0);
  });
});

describe("signed out", () => {
  it("every route sends an unauthenticated caller to the sign-in page and runs nothing (no data, no state change)", async () => {
    for (const r of routes) {
      const res = await request(`${a.origin}${fill(r.path)}`, { method: r.method as "GET", dispatcher: a.agent, maxRedirections: 0, headers: r.method === "POST" ? { origin: a.origin, "content-type": "application/x-www-form-urlencoded" } : {}, body: r.method === "POST" ? "_csrf=x" : null } as never);
      const text = await res.body.text();
      expect(res.statusCode, `${r.method} ${r.path}`).toBe(302); expect(String(res.headers["location"]), `${r.method} ${r.path}`).toBe("/login");
      expect(text.length, `${r.method} ${r.path} leaked a body`).toBeLessThan(200);
    }
  });
});

describe("every role on every route", () => {
  it("a role that is not listed for a route is refused with 403 (GET and POST), whatever the request carries", async () => {
    let checked = 0;
    for (const r of routes) for (const u of USERS) {
      if (r.roles.includes(ROLE[u]!)) continue;
      const s = S[u]!;
      const res = r.method === "GET" ? await s.get(fill(r.path)) : await s.post(fill(r.path), { x: "1" });
      expect(res.status, `${ROLE[u]} (${u}) on ${r.method} ${r.path}`).toBe(403); checked++;
    }
    expect(checked).toBeGreaterThan(60);
  });
  it("a listed role never gets a server error, and every authenticated page is no-store with the framing and sniffing protections", async () => {
    for (const r of routes) if (r.method === "GET") for (const u of USERS) {
      if (!r.roles.includes(ROLE[u]!)) continue;
      const res = await S[u]!.get(fill(r.path));
      expect(res.status, `${ROLE[u]} on GET ${r.path}`).toBeLessThan(500);
      if (res.status === 200 && !r.path.endsWith(".csv")) {
        expect(String(res.headers["cache-control"])).toContain("no-store"); expect(String(res.headers["x-content-type-options"])).toBe("nosniff");
        expect(String(res.headers["content-security-policy"])).toContain("default-src 'none'"); expect(String(res.headers["content-security-policy"])).not.toMatch(/unsafe/);
        expect(String(res.headers["x-frame-options"] ?? res.headers["content-security-policy"])).toMatch(/DENY|frame-ancestors 'none'/);
      }
    }
  });
});

describe("state changes need the token and the origin", () => {
  it("every POST route, for a role that may use it, refuses a missing or wrong CSRF token, a foreign origin and a wrong content type", async () => {
    let n = 0;
    for (const r of routes) {
      if (r.method !== "POST" || r.path === "/logout") continue;
      const u = USERS.find((x) => r.roles.includes(ROLE[x]!)); if (!u) continue;
      const s = S[u]!; const p = fill(r.path); n++;
      expect((await s.post(p, { x: "1" }, { csrf: null })).status, `${r.path} no token`).toBe(403);
      expect((await s.post(p, { x: "1" }, { csrf: "not-the-token" })).status, `${r.path} wrong token`).toBe(403);
      expect((await s.post(p, { x: "1" }, { origin: "https://evil.example" })).status, `${r.path} foreign origin`).toBe(403);
      expect((await s.post(p, { x: "1" }, { origin: null })).status, `${r.path} no origin`).toBe(403);
      expect([403, 415], `${r.path} json body`).toContain((await s.post(p, { x: "1" }, { contentType: "application/json", raw: JSON.stringify({ _csrf: s.csrf }) })).status);
      expect([403, 415], `${r.path} text body`).toContain((await s.post(p, { x: "1" }, { contentType: "text/plain", raw: `_csrf=${s.csrf}` })).status);
    }
    expect(n).toBeGreaterThanOrEqual(15);
  });
  it("another user's CSRF token does not work for this user's session", async () => {
    const r = routes.find((x) => x.method === "POST" && x.path === "/notes" )!;
    const res = await S["alice"]!.post(r.path, { x: "1" }, { csrf: S["bob"]!.csrf }); expect(res.status).toBe(403);
  });
});

describe("markup is never reflected", () => {
  const XSS = encodeURIComponent(`"><script>alert(1)</script><img src=x onerror=alert(2)><svg/onload=alert(3)>`);
  it("hostile query parameters on every readable page come back escaped (or ignored), never as live markup", async () => {
    for (const r of routes) if (r.method === "GET" && !r.path.endsWith(".csv")) {
      const res = await S["alice"]!.get(`${fill(r.path)}?q=${XSS}&period=${XSS}&signal=${XSS}&org=${XSS}&from=${XSS}&to=${XSS}&status=${XSS}&page=${XSS}`);
      expect(res.status, r.path).toBeLessThan(500);
      expect(res.text, r.path).not.toMatch(/<script>alert\(1\)|<img src=x onerror|<svg\/onload/i);
    }
  });
  it("hostile text saved through a form comes back escaped on the page that shows it", async () => {
    const note = `"><script>alert(1)</script><img src=x onerror=alert(2)>`;
    const res = await S["olivia"]!.post("/notes", { body: note, cid: "c-" + "a".repeat(10), note, text: note, title: note });
    expect(res.status).toBeLessThan(500);
    const page = await S["olivia"]!.get("/alerts");
    expect(page.text).not.toMatch(/<script>alert\(1\)|<img src=x onerror/i);
  });
});
