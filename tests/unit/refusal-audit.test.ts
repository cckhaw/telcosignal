// R-034 unit tests: the bounded audit of refusals, with a fake audit log and a controllable clock.
import { describe, it, expect } from "vitest";
import { RefusalAudit, refusalClass } from "../../src/audit/refusals.js";
import type { Audit, AuditEntry } from "../../src/audit/audit.js";

const fake = (fail = false) => { const rows: AuditEntry[] = []; const a = { record: async (e: AuditEntry) => { if (fail) throw new Error("down"); rows.push(e); } } as unknown as Audit; return { rows, a }; };
const ref = (actor: string, code = "INVALID_REQUEST", reason = "r") => ({ correlationId: "c", actor, code, reason });

describe("bounded audit of refusals (R-034)", () => {
  it("audits the first N refusals per actor per minute in full and counts the rest, then writes one summary when the minute ends", async () => {
    let t = 1_000_000_000; const { rows, a } = fake(); const g = new RefusalAudit(a, 5, () => t);
    const out = []; for (let i = 0; i < 12; i++) out.push(await g.refused(ref("bank-a")));
    expect(out.filter((x) => x === "audited")).toHaveLength(5); expect(out.filter((x) => x === "suppressed")).toHaveLength(7);
    expect(rows).toHaveLength(5);                                  // nothing more written during the minute
    t += 61_000; await g.flush();
    expect(rows).toHaveLength(6);
    const s = rows[5]!; expect(s.action).toBe("request.rejected.suppressed"); expect(s.actor).toBe("bank-a"); expect(s.outcome).toBe("other");
    expect(s.detail).toMatchObject({ suppressed: 7, audited: 5, window_s: 60 });
    await g.flush(); expect(rows).toHaveLength(6);                 // the summary is written once
  });
  it("the budget is per actor: one noisy actor does not use another's", async () => {
    const { rows, a } = fake(); const g = new RefusalAudit(a, 3, () => 5_000_000);
    for (let i = 0; i < 10; i++) await g.refused(ref("noisy"));
    for (let i = 0; i < 3; i++) expect(await g.refused(ref("quiet"))).toBe("audited");
    expect(rows.filter((r) => r.actor === "quiet")).toHaveLength(3);
  });
  it("security refusals have their own budget, so a flood of harmless ones cannot hide a replay or a failed login", async () => {
    const { rows, a } = fake(); const g = new RefusalAudit(a, 2, () => 9_000_000);
    for (let i = 0; i < 50; i++) await g.refused(ref("bank-a", "INVALID_REQUEST"));
    expect(await g.refused(ref("bank-a", "REPLAY_REJECTED"))).toBe("audited");
    expect(await g.refused(ref("bank-a", "AUTHENTICATION_FAILED"))).toBe("audited");
    expect(await g.refused(ref("bank-a", "ACCESS_DENIED"))).toBe("suppressed");   // third security refusal this minute
    expect(rows.filter((r) => r.outcome === "REPLAY_REJECTED")).toHaveLength(1);
    expect(refusalClass("REPLAY_REJECTED")).toBe("security"); expect(refusalClass("NOT_FOUND")).toBe("other");
  });
  it("a new minute starts a fresh budget and summarises the old window when the actor is still active", async () => {
    let t = 0; const { rows, a } = fake(); const g = new RefusalAudit(a, 1, () => t);
    await g.refused(ref("x")); await g.refused(ref("x")); await g.refused(ref("x"));
    t = 61_000; expect(await g.refused(ref("x"))).toBe("audited");
    expect(rows.map((r) => r.action)).toEqual(["request.rejected", "request.rejected.suppressed", "request.rejected"]);
    expect(rows[1]!.detail).toMatchObject({ suppressed: 2 });
  });
  it("a failing audit log never throws into the request, and a lost summary is retried", async () => {
    let t = 0; const bad = fake(true); const g = new RefusalAudit(bad.a, 1, () => t);
    await expect(g.refused(ref("x"))).resolves.toBe("audited"); await expect(g.refused(ref("x"))).resolves.toBe("suppressed");
    t = 61_000; await expect(g.flush()).resolves.toBeUndefined();
  });
  it("the stored detail carries only counts and a window, nothing from the request", async () => {
    const { rows, a } = fake(); const g = new RefusalAudit(a, 1, () => 0);
    await g.refused(ref("x", "INVALID_REQUEST", "secret-looking-reason")); await g.refused(ref("x", "INVALID_REQUEST", "secret-looking-reason")); await g.flush(true);
    expect(JSON.stringify(rows[1])).not.toContain("secret-looking-reason");
  });
  it("rejects a non-positive or fractional budget", () => { expect(() => new RefusalAudit(fake().a, 0)).toThrow(); expect(() => new RefusalAudit(fake().a, 1.5)).toThrow(); });
});
