// R-034 through the real pipeline: a certificate holder who floods refused requests cannot turn them into a flood of audit rows, the chain still verifies,
// and the log still shows that suppression happened.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { startHarness, num, type Harness } from "../helpers/harness.js";
import { verifyAuditChain } from "../../src/audit/audit.js";

let h: Harness;
beforeAll(async () => { h = await startHarness(); });
afterAll(async () => { await h.stop(); });
const flush = () => (h.app as unknown as { flushRefusalAudit(): Promise<void> }).flushRefusalAudit();
const rows = async (actor: string) => (await h.reporting.query("SELECT action, outcome, detail_text FROM audit_log WHERE actor=$1 ORDER BY audit_log.seq", [actor])).rows as Array<{ action: string; outcome: string; detail_text: string }>;

describe("refusal audit suppression (R-034)", () => {
  it("60 refused requests from one certificate write at most the budget in full, plus one chained summary; answers are unchanged", async () => {
    const budget = h.cfg.auditRefusalsPerMinute ?? 20;
    const before = (await rows("bank-a")).filter((r) => r.action.startsWith("request.rejected")).length;
    const n = num("0", "9100");
    const statuses = new Set<number>(); const t0 = Date.now();
    for (let i = 0; i < 60; i++) statuses.add((await h.call(h.bankA, "POST", "/v1/signals/sim-swap/check", { body: { phoneNumber: n, purposeCode: "FRAUD_PREVENTION" } })).status);   // no consentRef: 400 every time
    expect([...statuses]).toEqual([400]);                         // every one is still refused with the same answer
    await flush();
    const windows = Math.floor(Date.now() / 60_000) - Math.floor(t0 / 60_000) + 1;     // the budget is per minute: a run that crosses a minute boundary legitimately gets one budget per minute touched
    const after = (await rows("bank-a")).filter((r) => r.action.startsWith("request.rejected"));
    const full = after.filter((r) => r.action === "request.rejected").length - before;
    const summaries = after.filter((r) => r.action === "request.rejected.suppressed");
    expect(full).toBeLessThanOrEqual(budget * windows);
    expect(summaries.length).toBeGreaterThanOrEqual(1);
    const counted = summaries.reduce((a, r) => a + Number((JSON.parse(r.detail_text) as { suppressed: number }).suppressed), 0);
    expect(full + counted).toBeGreaterThanOrEqual(60);             // audited in full + counted = everything refused: nothing silently dropped
    expect((await verifyAuditChain(h.reporting, h.auditSink)).ok).toBe(true);
  });
  it("a successful signal, a consent and a token are still always audited in full", async () => {
    const n = num("0", "9101"); const c = await h.consent(h.bankA, n);
    const ok = await h.call(h.bankA, "POST", "/v1/signals/sim-swap/check", { body: { phoneNumber: n, purposeCode: "FRAUD_PREVENTION", consentRef: c.ref } });
    expect(ok.status).toBe(200);
    const r = await rows("bank-a");
    expect(r.some((x) => x.action === "consent.created")).toBe(true);
    expect(r.some((x) => x.action === "signal.sim_swap.check")).toBe(true);
  });
  it("another organisation's certificate has its own budget", async () => {
    for (let i = 0; i < 5; i++) await h.call(h.bankB, "POST", "/v1/signals/sim-swap/check", { body: { phoneNumber: num("0", "9102"), purposeCode: "FRAUD_PREVENTION" } });
    expect((await rows("bank-b")).filter((x) => x.action === "request.rejected").length).toBe(5);
  });
});
