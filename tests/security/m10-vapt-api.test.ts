// M10 VAPT: attacks on the participant plane that the earlier suites do not cover: signature rebinding across routes and methods, path and method
// confusion, races (replay, quota, revoke), token and certificate swapping, and response-header hygiene. Each attack must fail and must never reach a telco.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHash, randomBytes } from "node:crypto";
import { CompactSign } from "jose";
import { Agent, request } from "undici";
import { startHarness, num, type Harness, type TestClient } from "../helpers/harness.js";

let h: Harness;
beforeAll(async () => { h = await startHarness(); });
afterAll(async () => { await h.stop(); });

const SIM = "/v1/signals/sim-swap/check", DEV = "/v1/signals/device-swap/check";
async function sig(c: TestClient, method: string, htu: string, raw: string, jti = randomBytes(18).toString("base64url")): Promise<string> {
  const payload = JSON.stringify({ htm: method, htu, dig: createHash("sha256").update(raw).digest("base64url"), iat: Math.floor(Date.now() / 1000), jti });
  return new CompactSign(new TextEncoder().encode(payload)).setProtectedHeader({ alg: "ES256", kid: c.kid }).sign(c.key as never);
}
interface Sent { status: number; json: Record<string, unknown> | null; headers: Record<string, string | string[] | undefined>; text: string }
async function send(c: TestClient, method: string, path: string, o: { raw?: string; token?: string | null; signature?: string; headers?: Record<string, string>; agent?: TestClient } = {}): Promise<Sent> {
  const token = o.token === null ? undefined : (o.token ?? (await h.token(c)));
  const raw = o.raw ?? "";
  const headers: Record<string, string> = { ...(o.headers ?? {}) };
  if (token) headers["authorization"] = `Bearer ${token}`;
  if (raw) headers["content-type"] = "application/json";
  if (o.signature) headers["x-request-signature"] = o.signature;
  const r = await request(`https://localhost:${h.port}${path}`, { method: method as "POST", dispatcher: (o.agent ?? c).agent, headers, body: raw || null });
  const text = await r.body.text(); let json: Record<string, unknown> | null = null; try { json = JSON.parse(text) as Record<string, unknown>; } catch { /* not json */ }
  return { status: r.statusCode, json, headers: r.headers as Sent["headers"], text };
}
const bodyFor = (n: string, ref: string, extra: Record<string, unknown> = {}) => JSON.stringify({ phoneNumber: n, consentRef: ref, purposeCode: "FRAUD_PREVENTION", ...extra });

describe("a signature is bound to one route and one method", () => {
  it("a signature made for sim-swap is refused on device-swap (and on any other path), and nothing reaches a telco", async () => {
    const n = num("1", "9500"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const a0 = h.telco.calls;
    const forSim = await sig(h.bankA, "POST", SIM, raw);
    expect((await send(h.bankA, "POST", DEV, { raw, signature: forSim })).status).toBe(401);
    expect((await send(h.bankA, "POST", "/v1/consents", { raw, signature: forSim })).status).toBeGreaterThanOrEqual(400);
    expect(h.telco.calls).toBe(a0);
  });
  it("a signature for another HTTP method is refused", async () => {
    const n = num("1", "9501"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const wrongMethod = await sig(h.bankA, "GET", SIM, raw);
    expect((await send(h.bankA, "POST", SIM, { raw, signature: wrongMethod })).status).toBe(401);
    const wrongPath = await sig(h.bankA, "POST", SIM + "/", raw);
    expect((await send(h.bankA, "POST", SIM, { raw, signature: wrongPath })).status).toBe(401);
  });
  it("one signature, two different bodies: the second is refused (the digest binds the exact bytes)", async () => {
    const n = num("1", "9502"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const s = await sig(h.bankA, "POST", SIM, raw);
    const spaced = raw.replace(",", ", ");                      // same JSON meaning, different bytes
    expect((await send(h.bankA, "POST", SIM, { raw: spaced, signature: s })).status).toBe(401);
  });
});

describe("path, method and header confusion", () => {
  it("variants of the route path never reach the handler: trailing slash, double slash, case, encoded slash and dots, appended segments", async () => {
    const n = num("1", "9510"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref); const a0 = h.telco.calls;
    for (const p of [SIM + "/", "/" + SIM, SIM.toUpperCase(), SIM.replace("sim-swap", "sim%2dswap"), SIM + "%2f", "/v1/signals/../signals/sim-swap/check", "/v1/signals/sim-swap/check/x", "/v1/signals/sim-swap%2fcheck", "/v1/signals/./sim-swap/check", SIM + "%00"]) {
      const r = await send(h.bankA, "POST", p, { raw, signature: await sig(h.bankA, "POST", p, raw) });
      expect([400, 401, 404], `${p} -> ${r.status}`).toContain(r.status);      // 401: a percent-encoded hyphen is the same route, but the signature was made for the other spelling
    }
    expect(h.telco.calls).toBe(a0);
  });
  it("a query string cannot supply or override a body field", async () => {
    const n = num("1", "9511"); const c = await h.consent(h.bankA, n);
    const missing = JSON.stringify({ phoneNumber: n, consentRef: c.ref });          // purposeCode missing from the body, offered in the query
    const r = await send(h.bankA, "POST", SIM + "?purposeCode=FRAUD_PREVENTION", { raw: missing, signature: await sig(h.bankA, "POST", SIM, missing) });
    expect(r.status).toBe(400);
  });
  it("other methods on a signal route are refused, and a method-override header does not turn them into a POST", async () => {
    const n = num("1", "9512"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref); const a0 = h.telco.calls;
    for (const m of ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"]) {
      for (const ov of [{}, { "x-http-method-override": "POST" }, { "x-method-override": "POST" }, { "x-http-method": "POST" }]) {
        const r = await send(h.bankA, m, SIM, { headers: ov, ...(m === "GET" || m === "HEAD" ? {} : { raw }) });
        expect([400, 401, 404, 405], `${m} ${JSON.stringify(ov)} -> ${r.status}`).toContain(r.status);
      }
    }
    expect(h.telco.calls).toBe(a0);
  });
  it("a spoofed Origin or forwarded-address header changes nothing", async () => {
    const n = num("1", "9513"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const r = await send(h.bankA, "POST", SIM, { raw, signature: await sig(h.bankA, "POST", SIM, raw), headers: { origin: "https://evil.example", "x-forwarded-for": "10.0.0.1", "x-forwarded-host": "evil.example", forwarded: "for=10.0.0.1;host=evil.example" } });
    expect(r.status).toBe(200); expect(r.text).not.toContain("evil.example");
  });
});

describe("races", () => {
  it("one signed request sent twenty times at once is accepted exactly once (replay protection is atomic)", async () => {
    const n = num("1", "9520"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const token = await h.token(h.bankA), s = await sig(h.bankA, "POST", SIM, raw);
    const a0 = h.telco.calls;
    const rs = await Promise.all(Array.from({ length: 20 }, () => send(h.bankA, "POST", SIM, { raw, token, signature: s })));
    const ok = rs.filter((r) => r.status === 200).length, replays = rs.filter((r) => r.status === 401 && r.json?.["code"] === "REPLAY_REJECTED").length, limited = rs.filter((r) => r.status === 429).length;
    expect(ok).toBe(1); expect(ok + replays + limited).toBe(20);
    expect(h.telco.calls - a0).toBe(1);
  });
  it("forty parallel valid requests against a limit of five: at most five are served, the rest are refused with 429", async () => {
    const hl = await startHarness({ limits: { perParticipantSignalPerMinute: 5 } });
    try {
      const n = num("1", "9521"); const cons = await hl.consent(hl.bankA, n);
      const raw = bodyFor(n, cons.ref); const token = await hl.token(hl.bankA);
      const go = async () => { const s = await sig(hl.bankA, "POST", SIM, raw); const r = await request(`https://localhost:${hl.port}${SIM}`, { method: "POST", dispatcher: hl.bankA.agent, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "x-request-signature": s }, body: raw }); await r.body.dump(); return r.statusCode; };
      const rs = await Promise.all(Array.from({ length: 40 }, go));
      const served = rs.filter((x) => x === 200).length, limited = rs.filter((x) => x === 429).length;
      expect(served).toBeLessThanOrEqual(5); expect(served).toBeGreaterThan(0); expect(served + limited).toBe(40);
    } finally { await hl.stop(); }
  });
  it("after a consent is revoked, the very next requests (even in parallel) are refused", async () => {
    const c = await h.newClient("revoke-bank", h.orgA, ["device-swap:check", "consent:write", "consent:read"]);
    const n = num("1", "9522"); const cons = await h.consent(c, n, { signals: ["DEVICE_SWAP"] });
    const raw = bodyFor(n, cons.ref);
    expect((await send(c, "POST", DEV, { raw, signature: await sig(c, "POST", DEV, raw) })).status).toBe(200);
    const rv = await h.call(c, "POST", `/v1/consents/${cons.id}/revoke`, {}); expect(rv.status).toBe(200);
    const rs = await Promise.all(Array.from({ length: 10 }, async () => send(c, "POST", DEV, { raw, signature: await sig(c, "POST", DEV, raw) })));
    for (const r of rs) { expect(r.status).toBe(403); expect(r.json?.["code"]).toBe("CONSENT_REQUIRED"); }
  });
});

describe("tokens, certificates and signatures belong together", () => {
  it("bank A's token presented over bank B's certificate (with bank B's own signature) is refused", async () => {
    const n = num("1", "9530"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const tokenA = await h.token(h.bankA); const a0 = h.telco.calls;
    const r = await send(h.bankB, "POST", SIM, { raw, token: tokenA, signature: await sig(h.bankB, "POST", SIM, raw) });
    expect(r.status).toBe(401); expect(h.telco.calls).toBe(a0);
  });
  it("bank A's token with bank A's certificate but bank B's signature is refused", async () => {
    const n = num("1", "9531"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const r = await send(h.bankA, "POST", SIM, { raw, signature: await sig(h.bankB, "POST", SIM, raw) });
    expect(r.status).toBe(401);
  });
  it("a token cannot be tampered with: changing the scope or the client in the payload breaks the signature", async () => {
    const t = await h.token(h.bankA); const [hd, pl, sg] = t.split(".") as [string, string, string];
    const claims = JSON.parse(Buffer.from(pl, "base64url").toString("utf8")) as Record<string, unknown>;
    for (const patch of [{ scope: "statements:read kyc-match:check consent:write sim-swap:check" }, { client_id: "bank-b" }, { sub: "bank-b" }]) {
      const forged = `${hd}.${Buffer.from(JSON.stringify({ ...claims, ...patch })).toString("base64url")}.${sg}`;
      const r = await send(h.bankA, "GET", "/v1/statements", { token: forged });
      expect(r.status, JSON.stringify(patch)).toBe(401);
    }
  });
});

describe("client certificates", () => {
  const tryConnect = async (pem: { cert: string; key: string }): Promise<string> => {
    const agent = new Agent({ connect: { ca: h.pki.caCert, cert: pem.cert, key: pem.key, rejectUnauthorized: true } });
    try { const r = await request(`https://localhost:${h.port}/.well-known/jwks.json`, { dispatcher: agent }); await r.body.dump(); return `http ${r.statusCode}`; }
    catch (e) { return `refused ${(e as { code?: string }).code ?? (e as Error).name}`; }
    finally { await agent.close(); }
  };
  it("a certificate whose key usage is server authentication only is not accepted as a client certificate", async () => {
    expect(await tryConnect(h.pki.issue("eku-server-only", { server: true }))).toMatch(/^refused/);
  });
  it("a certificate from a CA the platform does not trust is refused at the handshake", async () => {
    expect(await tryConnect(h.pki.issue("rogue-client", { ca: "rogue" }))).toMatch(/^refused/);
  });
  it("a certificate from the trusted CA but not registered for any client reaches no data: no token can be obtained and no signal answered", async () => {
    const stranger = h.pki.issue("unregistered-client");
    expect(await tryConnect(stranger)).toMatch(/^http 200$/);                        // the public key set is public; that is all it can fetch
    const agent = new Agent({ connect: { ca: h.pki.caCert, cert: stranger.cert, key: stranger.key } });
    try {
      for (const [path, body] of [["/oauth/token", "grant_type=client_credentials&client_id=bank-a&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=x.y.z"], ["/v1/signals/sim-swap/check", "{}"], ["/v1/statements", ""]] as const) {
        const r = await request(`https://localhost:${h.port}${path}`, { method: body ? "POST" : "GET", dispatcher: agent, headers: body ? { "content-type": path === "/oauth/token" ? "application/x-www-form-urlencoded" : "application/json" } : {}, body: body || null });
        await r.body.dump(); expect([400, 401, 403], `${path} -> ${r.statusCode}`).toContain(r.statusCode);
      }
    } finally { await agent.close(); }
  });
});

describe("responses give nothing away", () => {
  it("every kind of answer carries the hardening headers and no server identification or cookie", async () => {
    const n = num("1", "9540"); const c = await h.consent(h.bankA, n); const raw = bodyFor(n, c.ref);
    const rs: Sent[] = [
      await send(h.bankA, "POST", SIM, { raw, signature: await sig(h.bankA, "POST", SIM, raw) }),       // 200
      await send(h.bankA, "POST", SIM, { raw: "{", signature: await sig(h.bankA, "POST", SIM, "{") }),  // 400
      await send(h.bankA, "POST", SIM, { raw, token: null }),                                              // 401
      await send(h.bankA, "GET", "/nothing-here"),                                                         // 404
      await send(h.bankC, "POST", SIM, { raw, signature: await sig(h.bankC, "POST", SIM, raw) }),        // 403 (no scope)
    ];
    expect(rs.map((r) => r.status)).toEqual([200, 400, 401, 404, 403]);
    for (const r of rs) {
      expect(r.headers["cache-control"]).toBe("no-store"); expect(r.headers["x-content-type-options"]).toBe("nosniff"); expect(String(r.headers["strict-transport-security"])).toContain("max-age=");
      for (const bad of ["server", "x-powered-by", "set-cookie", "access-control-allow-origin", "x-aspnet-version"]) expect(r.headers[bad], bad).toBeUndefined();
      expect(r.text).not.toMatch(/fastify|node\.js|express|postgres|stack|at\s+\S+\s+\(/i);
    }
    for (const r of rs.slice(1)) expect(String(r.headers["content-type"])).toContain("application/problem+json");
  });
});
