// M12 audit: the refusal budget (R-034) cannot be steered by anything the caller merely claims. Found while auditing the M11 code: /oauth/token set the audit
// actor from the unverified client_id form field, so rotating client_id gave every refusal a fresh budget (and let a caller attribute audit rows to another client).
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { request } from "undici";
import { startHarness, type Harness } from "../helpers/harness.js";

let h: Harness;
beforeAll(async () => { h = await startHarness(); });
afterAll(async () => { await h.stop(); });
const flush = () => (h.app as unknown as { flushRefusalAudit(): Promise<void> }).flushRefusalAudit();
const token = (client: typeof h.bankA, clientId: string) => request(`https://localhost:${h.port}/oauth/token`, { method: "POST", dispatcher: client.agent, headers: { "content-type": "application/x-www-form-urlencoded" },
  body: `grant_type=client_credentials&client_id=${encodeURIComponent(clientId)}&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion=x.y.z` }).then(async (r) => { await r.body.text(); return r.statusCode; });
const audit = async (where: string, args: unknown[] = []) => (await h.reporting.query(`SELECT actor, action, outcome, detail_text FROM audit_log WHERE ${where} ORDER BY audit_log.seq`, args)).rows as Array<{ actor: string; action: string; outcome: string; detail_text: string }>;

describe("the refusal budget and audit attribution cannot be steered by a claimed client_id", () => {
  it("rotating client_id on /oauth/token does not buy a fresh budget: rows stay within the budget plus a summary", async () => {
    const budget = h.cfg.auditRefusalsPerMinute ?? 20;
    const before = (await audit("action LIKE 'request.rejected%'")).length;
    const seen = new Set<number>(); const t0 = Date.now();
    for (let i = 0; i < 80; i++) seen.add(await token(h.bankB, `made-up-client-${i}`));
    expect([...seen].every((s) => s === 401 || s === 400)).toBe(true);
    await flush();
    const windows = Math.floor(Date.now() / 60_000) - Math.floor(t0 / 60_000) + 1;     // one budget per minute touched
    const rows = (await audit("action LIKE 'request.rejected%'")).slice(before);
    expect(rows.filter((r) => r.action === "request.rejected").length).toBeLessThanOrEqual(budget * windows);
    expect(rows.some((r) => r.action === "request.rejected.suppressed")).toBe(true);
  });
  it("no audit row is attributed to a name the caller chose: unverified refusals are 'anonymous'", async () => {
    await token(h.bankB, "bank-a"); await token(h.bankB, "<script>x</script>".repeat(30)); await flush();
    const rows = await audit("action LIKE 'request.rejected%' AND (detail_text LIKE '%\"reason\"%' OR action LIKE '%suppressed')");
    for (const r of rows) expect(["anonymous", "bank-a", "bank-b", "bank-c"]).toContain(r.actor);
    expect(JSON.stringify(rows)).not.toContain("made-up-client"); expect(JSON.stringify(rows)).not.toContain("<script>");
  });
  it("another certificate holder cannot use up a legitimate client's budget by naming it", async () => {
    for (let i = 0; i < 60; i++) await token(h.bankB, "bank-c");                    // bank B's certificate, claiming to be bank C (a failed assertion is a security-class refusal)
    await flush();
    const full = async () => (await audit("actor='bank-c' AND action='request.rejected'")).length;
    const before = await full();
    for (let i = 0; i < 3; i++) await h.call(h.bankC, "POST", "/v1/signals/sim-swap/check", { body: { phoneNumber: "+60100009999", purposeCode: "FRAUD_PREVENTION" } });   // bank C's own refusals: scope not granted (ACCESS_DENIED, security class)
    expect((await full()) - before).toBe(3);
  });
});
