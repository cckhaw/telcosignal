// M10: database privilege audit, read from the catalog of a freshly migrated database. These are the invariants the security model relies on;
// a new migration that breaks one fails here instead of being found in production.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { startHarness, type Harness } from "../helpers/harness.js";

let h: Harness;
beforeAll(async () => { h = await startHarness(); });
afterAll(async () => { await h.stop(); });
const q = async (sql: string, p: unknown[] = []) => (await h.migrator.query(sql, p)).rows as Array<Record<string, unknown>>;

describe("roles", () => {
  it("no platform role is a superuser, creates databases or roles; only the key-lookup role bypasses row-level security", async () => {
    const rows = await q("SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname LIKE 'ts\\_%'");
    expect(rows.length).toBeGreaterThanOrEqual(9);
    for (const r of rows) { expect(r["rolsuper"], String(r["rolname"])).toBe(false); expect(r["rolcreatedb"], String(r["rolname"])).toBe(false); expect(r["rolcreaterole"], String(r["rolname"])).toBe(false); }
    expect(rows.filter((r) => r["rolbypassrls"]).map((r) => r["rolname"])).toEqual(["ts_lookup"]);
  });
  it("roles that own definer functions cannot log in", async () => {
    const rows = await q("SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname IN ('ts_audit','ts_config','ts_lookup','ts_switch')");
    expect(rows.length).toBe(4); for (const r of rows) expect(r["rolcanlogin"], String(r["rolname"])).toBe(false);
  });
});

describe("schema", () => {
  it("no platform role can create objects in the public schema", async () => {
    const rows = await q("SELECT rolname FROM pg_roles WHERE rolname LIKE 'ts\\_%' AND has_schema_privilege(rolname, 'public', 'CREATE')");
    expect(rows.map((r) => r["rolname"]).filter((x) => x !== "ts_migrator")).toEqual([]);
  });
});

describe("privileged functions", () => {
  it("every SECURITY DEFINER function pins its search_path (no hijack through a schema the caller controls)", async () => {
    const rows = await q("SELECT p.proname, p.proconfig::text cfg FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef");
    expect(rows.length).toBeGreaterThan(15);
    for (const r of rows) expect(String(r["cfg"]), String(r["proname"])).toMatch(/search_path=pg_catalog, public/);
  });
  it("no SECURITY DEFINER function can be executed by PUBLIC, and none is owned by a role that can log in (F-M10-1)", async () => {
    const rows = await q(`SELECT p.proname, p.proacl::text acl, r.rolcanlogin, r.rolname owner FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles r ON r.oid=p.proowner WHERE n.nspname='public' AND p.prosecdef`);
    for (const r of rows) {
      expect(r["acl"], `${String(r["proname"])} has no explicit ACL (PUBLIC would execute it)`).not.toBeNull();
      expect(String(r["acl"]), String(r["proname"])).not.toMatch(/(^|[{,])=X\//);
      expect(r["rolcanlogin"], `${String(r["proname"])} is owned by a role that can log in (${String(r["owner"])})`).toBe(false);
    }
  });
  it("the participant plane's role can call only the few definer functions it needs", async () => {
    const rows = await q(`SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.prosecdef AND has_function_privilege('ts_app', p.oid, 'EXECUTE') ORDER BY 1`);
    expect(rows.map((r) => r["proname"])).toEqual(["abuse_suspend", "audit_append", "authn_client_keys", "authn_lookup_client"]);
  });
});

describe("tables", () => {
  const OPEN = ["audit_log", "porting", "schema_migrations", "signals"];      // no row-level security on purpose: append-only log read through a definer function, keyed routing hashes, migration ledger, the signal registry
  it("every table that carries an org_id has forced row-level security (audit_log is protected by grants and a definer function instead)", async () => {
    const rows = await q(`SELECT c.relname, c.relrowsecurity rls, c.relforcerowsecurity forced FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='org_id' AND NOT a.attisdropped WHERE n.nspname='public' AND c.relkind='r'`);
    expect(rows.length).toBeGreaterThanOrEqual(15);
    for (const r of rows) if (r["relname"] !== "audit_log") { expect(r["rls"], String(r["relname"])).toBe(true); expect(r["forced"], String(r["relname"])).toBe(true); }
  });
  it("the only tables without row-level security are the documented ones", async () => {
    const rows = await q(`SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND NOT c.relrowsecurity ORDER BY 1`);
    expect(rows.map((r) => r["relname"])).toEqual(OPEN);
  });
  it("PUBLIC holds no table privilege; the participant role can never UPDATE or DELETE anything and may insert only into its four append-only tables", async () => {
    expect((await q("SELECT table_name FROM information_schema.role_table_grants WHERE grantee='PUBLIC' AND table_schema='public'")).length).toBe(0);
    const app = await q("SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee='ts_app' AND table_schema='public'");
    expect(app.filter((r) => ["UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"].includes(String(r["privilege_type"])))).toEqual([]);
    expect(app.filter((r) => r["privilege_type"] === "INSERT").map((r) => r["table_name"]).sort()).toEqual(["abuse_flag", "consents", "request_log", "usage_record"]);
  });
  it("the reporting role is read-only and the billing role writes only statements", async () => {
    const rep = await q("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee='ts_reporting' AND table_schema='public'");
    expect([...new Set(rep.map((r) => r["privilege_type"]))]).toEqual(["SELECT"]);
    const bill = await q("SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee='ts_billing' AND table_schema='public' AND privilege_type <> 'SELECT'");
    expect(bill).toEqual([{ table_name: "statement", privilege_type: "INSERT" }]);
  });
  it("nobody but the schema owner can change the audit log or the usage records", async () => {
    for (const role of ["ts_app", "ts_reporting", "ts_billing", "ts_worker", "ts_admin"]) {
      const r = await q("SELECT table_name, privilege_type FROM information_schema.role_table_grants WHERE grantee=$1 AND table_name IN ('audit_log') AND privilege_type <> 'SELECT'", [role]);
      expect(r, `${role} on audit_log`).toEqual([]);
      const u = await q("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee=$1 AND table_name='usage_record' AND privilege_type NOT IN ('SELECT','INSERT')", [role]);
      expect(u, `${role} on usage_record`).toEqual([]);
    }
    await expect(h.pool.query("DELETE FROM usage_record")).rejects.toThrow(/permission denied/i);
    await expect(h.pool.query("UPDATE audit_log SET outcome='x'")).rejects.toThrow(/permission denied/i);
  });
});
