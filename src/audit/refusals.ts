// R-034: bounded audit of refused requests. Every refusal used to be a serialised write to the hash-chained audit log, so a certificate holder could turn its
// request limit into database writes and log growth. Now, per actor and per minute, the first N refusals in each class are audited in full; the rest are NOT
// written one by one but counted, and when the minute ends ONE summary row ("N refusals suppressed") goes into the same hash chain, so the log still shows
// that suppression happened, for whom and how much. Suppressed refusals still reach the request log and the security log, and still count toward the
// enumeration alerts and per-certificate suspension (those do not depend on this log).
// Two classes have separate budgets so a flood of cheap, harmless refusals cannot hide a security-significant one: "security" (authentication, replay,
// access) and "other". Only refusals are ever suppressed; successes, consents, token issue, billing and admin actions are always audited in full.
import type { Audit } from "./audit.js";

export type RefusalClass = "security" | "other";
const SECURITY_CODES = new Set(["AUTHENTICATION_FAILED", "REPLAY_REJECTED", "ACCESS_DENIED"]);
export const refusalClass = (code: string): RefusalClass => (SECURITY_CODES.has(code) ? "security" : "other");
const WINDOW_MS = 60_000;

interface Bucket { win: number; audited: number; suppressed: number; actor: string; cls: RefusalClass; peer?: string }

export class RefusalAudit {
  private readonly buckets = new Map<string, Bucket>();
  private timer: NodeJS.Timeout | undefined;
  constructor(private readonly audit: Audit, private readonly perMinute: number, private readonly now: () => number = Date.now) {
    if (!Number.isInteger(perMinute) || perMinute < 1) throw new Error("audited refusals per actor per minute must be a positive integer");
  }
  /** Start the periodic flush of finished windows (so a summary is written even if the actor goes quiet). */
  start(everyMs = 15_000): void { if (!this.timer) { this.timer = setInterval(() => { void this.flush(); }, everyMs); this.timer.unref(); } }
  async stop(): Promise<void> { if (this.timer) clearInterval(this.timer); this.timer = undefined; await this.flush(true); }

  /** Audit this refusal in full, or count it. Never throws (a refusal must still be answered). */
  /** `actor` must be a VERIFIED client id or "anonymous". `peer` (the verified TLS client certificate thumbprint) is what an unauthenticated refusal is budgeted against:
   *  anything the caller merely claims (a client_id form field, a header) must never choose its own budget, or rotating it would bypass the limit. */
  async refused(e: { correlationId: string; actor: string; code: string; reason: string; peer?: string | undefined }): Promise<"audited" | "suppressed"> {
    const cls = refusalClass(e.code); const peer = e.actor === "anonymous" ? (e.peer ?? "none").slice(0, 16) : undefined;
    const key = `${peer !== undefined ? `peer:${peer}` : `actor:${e.actor}`}\u0000${cls}`; const win = Math.floor(this.now() / WINDOW_MS);
    let b = this.buckets.get(key);
    if (b && b.win !== win) { await this.summarise(b); b = undefined; }
    if (!b) { b = { win, audited: 0, suppressed: 0, actor: e.actor, cls, ...(peer !== undefined ? { peer } : {}) }; this.buckets.set(key, b); }
    if (b.audited >= this.perMinute) { b.suppressed += 1; return "suppressed"; }
    b.audited += 1;
    await this.audit.record({ correlationId: e.correlationId, actor: e.actor, action: "request.rejected", outcome: e.code, detail: { reason: e.reason, ...(b.peer !== undefined ? { peer: b.peer } : {}) } }).catch(() => undefined);
    return "audited";
  }

  private async summarise(b: Bucket): Promise<void> {
    if (b.suppressed === 0) return;
    const n = b.suppressed; b.suppressed = 0;
    await this.audit.record({ correlationId: `suppressed-${b.win}`, actor: b.actor, action: "request.rejected.suppressed", outcome: b.cls, detail: { suppressed: n, audited: b.audited, window_s: WINDOW_MS / 1000, window_start_ms: b.win * WINDOW_MS, ...(b.peer !== undefined ? { peer: b.peer } : {}) } }).catch(() => { b.suppressed += n; });
  }
  /** Write the summary rows of finished windows (all windows when `all`), and forget idle buckets. */
  async flush(all = false): Promise<void> {
    const win = Math.floor(this.now() / WINDOW_MS);
    for (const [key, b] of [...this.buckets]) {
      if (!all && b.win === win) continue;
      await this.summarise(b);
      if (b.suppressed === 0 && b.win !== win) this.buckets.delete(key);
    }
  }
}
