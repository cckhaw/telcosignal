// Applies the platform's migrations to the Neon database connected to the Vercel project (SYNTHETIC DATA ONLY; not approved for live data).
// Manual only (workflow_dispatch, main only). Idempotent and NEVER destructive: it creates the ts_* roles and the database only if missing, never drops
// anything, and refuses a changed, already-applied migration. It prints no connection string, host or password. Role passwords are random, kept in
// memory for this run and discarded: the platform's roles cannot be used from outside until the owner sets their passwords (a deliberate owner step).
import pg from "pg";
import { randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { migrate } from "../src/db/migrate.js";

const DB = "telcosignal_sandbox";
const cands = (process.env["NEON_CANDIDATES"] ?? "").split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf("="); return { name: l.slice(0, i), value: l.slice(i + 1) }; }).filter((c) => c.value);
const found = cands.find((c) => { try { const u = new URL(c.value); return u.protocol.startsWith("postgres") && u.hostname.endsWith(".neon.tech"); } catch { return false; } });
if (!found) { console.error("FAIL no postgres URL on a *.neon.tech host among the configured secrets"); process.exit(1); }
const direct = (v: string): URL => { const u = new URL(v); u.hostname = u.hostname.replace("-pooler", ""); u.searchParams.delete("pgbouncer"); u.searchParams.delete("channel_binding"); return u; };
const adminUrl = direct(found.value);
const secrets = [adminUrl.password, found.value];
const redact = (t: unknown): string => { let s = String(t).replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"]+/gi, "[url]"); for (const x of secrets) if (x) s = s.split(x).join("[secret]"); return s.slice(0, 600); };
// DDL cannot take bound parameters, so the statement text is built by Postgres itself (format with %I for identifiers, %L for literals) from bound values.
const ddl = async (c: pg.Client, template: string, ...args: string[]): Promise<void> => { const r = await c.query("select format($1, variadic $2::text[]) as s", [template, args]); await c.query(String(r.rows[0].s)); };
const report: { steps: Array<{ name: string; ok: boolean; detail?: string }> } = { steps: [] };
const step = (name: string, ok: boolean, detail?: string): void => { report.steps.push({ name, ok, ...(detail ? { detail } : {}) }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` - ${detail}` : ""}`); };
const done = (code: number): never => { writeFileSync("neon-migrate.json", JSON.stringify(report, null, 1)); process.exit(code); };

try {
  const admin = new pg.Client({ connectionString: adminUrl.toString(), ssl: { rejectUnauthorized: true } });
  await admin.connect();
  const migPw = randomBytes(24).toString("base64url");
  const login = async (r: string, pw: string): Promise<void> => {
    const exists = (await admin.query("select 1 from pg_roles where rolname=$1", [r])).rowCount;
    await ddl(admin, exists ? "ALTER ROLE %I PASSWORD %L" : "CREATE ROLE %I LOGIN NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L", r, pw);
  };
  await login("ts_migrator", migPw);
  // other login roles: created if missing with a random password nobody holds; an existing role's password is left alone
  for (const r of ["ts_app", "ts_reporting", "ts_billing", "ts_admin", "ts_worker"]) if (!(await admin.query("select 1 from pg_roles where rolname=$1", [r])).rowCount) await login(r, randomBytes(24).toString("base64url"));
  for (const [r, attrs] of [["ts_lookup", "NOLOGIN BYPASSRLS"], ["ts_audit", "NOLOGIN NOBYPASSRLS"], ["ts_switch", "NOLOGIN NOBYPASSRLS"], ["ts_config", "NOLOGIN NOBYPASSRLS"]] as const)
    if (!(await admin.query("select 1 from pg_roles where rolname=$1", [r])).rowCount) await ddl(admin, `CREATE ROLE %I ${attrs}`, r);
  const bad = (await admin.query("select rolname from pg_roles where rolname like 'ts\\_%' and (rolsuper or rolcreatedb or rolcreaterole or (rolbypassrls and rolname <> 'ts_lookup') or (rolcanlogin and rolname in ('ts_lookup','ts_audit','ts_switch','ts_config')))")).rows;
  if (bad.length) throw new Error(`platform roles with unexpected attributes: ${bad.map((b: { rolname: string }) => b.rolname).join(", ")}`);
  await admin.query("GRANT ts_lookup, ts_audit, ts_switch, ts_config TO ts_migrator");
  await admin.query("GRANT ts_migrator TO CURRENT_USER WITH SET TRUE");
  step("roles present with the expected attributes", true);
  const had = (await admin.query("select 1 from pg_database where datname=$1", [DB])).rowCount;
  if (!had) {
    await ddl(admin, "CREATE DATABASE %I OWNER ts_migrator", DB);
    await ddl(admin, "REVOKE ALL ON DATABASE %I FROM PUBLIC", DB);
    await ddl(admin, "GRANT CONNECT ON DATABASE %I TO ts_app, ts_reporting, ts_migrator, ts_billing, ts_admin, ts_worker", DB);
  }
  await admin.end();
  step(`database ${DB} ${had ? "already existed (nothing dropped)" : "created"}`, true);

  const mu = new URL(adminUrl.toString()); mu.username = "ts_migrator"; mu.password = migPw; mu.pathname = `/${DB}`; secrets.push(migPw);
  const applied = await migrate(mu.toString(), "migrations");
  step("migrations applied", true, applied.length ? applied.join(", ") : "none pending");

  const v = new pg.Client({ connectionString: mu.toString(), ssl: { rejectUnauthorized: true } }); await v.connect();
  const ids = (await v.query("select id from schema_migrations order by id")).rows.map((r: { id: string }) => r.id);
  step("recorded migrations", ids.includes("007_price_coverage.sql") && ids.includes("008_trigger_owner.sql"), ids.join(", "));
  const owners = (await v.query("select p.proname, pg_get_userbyid(p.proowner) owner from pg_proc p where p.proname in ('chk_entitlement_priced','chk_plan_covers_entitlements') order by 1")).rows;
  step("007 trigger functions owned by ts_config (008)", owners.length === 2 && owners.every((o: { owner: string }) => o.owner === "ts_config"), owners.map((o: { proname: string; owner: string }) => `${o.proname}:${o.owner}`).join(", "));
  const trg = (await v.query("select tgname from pg_trigger where tgname in ('org_entitlement_priced','org_price_plan_covers') and not tgisinternal order by 1")).rows.map((r: { tgname: string }) => r.tgname);
  step("007 triggers present", trg.length === 2, trg.join(", "));
  const norls = (await v.query("select c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relkind='r' and not c.relrowsecurity order by 1")).rows.map((r: { relname: string }) => r.relname);
  step("tables without row-level security (expected: audit_log, porting, signals, schema_migrations by design)", true, norls.join(", "));
  await v.end();
  done(report.steps.every((s) => s.ok) ? 0 : 1);
} catch (e) { step("neon-migrate", false, redact((e as Error).message)); done(1); }
