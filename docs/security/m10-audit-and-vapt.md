# M10 security audit and VAPT (2026-11-29)

> **Self-conducted** by the author of the code. It is **not** the independent penetration test and code review that gates G1 and G2 require, it was run against the **sandbox with mock telcos**, and nothing here is a certification or a statement of compliance. A test that finds nothing shows that the attacks I thought of failed; it cannot show that no attack exists. NOT approved for live data.

Scope: `main` at `56c3d33` (the platform after M9 and the portal work). Earlier rounds: [M6](audit-and-pentest-report.md) (first full audit and pen test) and [M8](m8-audit.md) (re-audit after the second-wave signals). This round looks for what those did not cover.

## Method

1. **Static and supply chain.** Semgrep (152 rules), dependency audit with registry signature and provenance verification, history secret scan, review of dangerous APIs (process spawning, dynamic evaluation, weak crypto, non-constant-time comparisons, file paths from input), Docker and workflow review.
2. **Live black-box (VAPT) against the started sandbox.** The DAST (61 checks) and the penetration test (72 checks: TLS downgrade and weak ciphers, raw HTTP and smuggling-style abuse, slow clients, floods, parser and injection fuzzing, cross-tenant access, rate-limit evasion).
3. **New attack suites** (run in-process through the real TLS, token, signature and database path): `m10-vapt-api` (17 tests), `m10-admin-matrix` (8 tests, generated from the portal's own route inventory), `m10-db-audit` (11 tests, read from the database catalog).
4. **Database privilege audit** from the catalog of a freshly migrated database.

## Results

| Area | Result |
|---|---|
| `npm audit`; registry signatures and provenance | 0 vulnerabilities; 215 packages with verified signatures, 90 with verified attestations |
| Semgrep | 0 findings |
| Process spawning / eval / weak crypto / secret comparisons / file paths | One `execFile` (backup, fixed argument list); no eval; no weak hash or insecure randomness in `src` (one non-security `Math.random` in a script); secrets compared with `timingSafeEqual`; file paths come from code constants and trusted configuration |
| Live DAST | 61 of 61 passed |
| Live penetration test | 72 of 72 passed (raw results: `pentest-results.json`) |
| Signature binding | A signature made for one route or method is refused on every other; changed bytes, a different spelling of the path and another client's signature are refused |
| Path, method and header confusion | Trailing and double slashes, case, encoded slashes and dots, NUL, appended segments, query-string field injection, seven HTTP methods with four method-override headers, spoofed origin and forwarded headers: none reached a handler or a telco |
| Races | The same signed request sent 20 times at once is accepted exactly once and reaches the telco once; 40 parallel requests against a limit of 5 serve at most 5; after a consent is revoked, the next 10 parallel requests are all refused |
| Token, certificate and signature pairing | Bank A's token over bank B's certificate, bank A's token with bank B's signature, and tokens with a forged scope or client are all refused |
| Client certificates | A server-auth-only certificate, a certificate from an untrusted CA and a valid but unregistered certificate cannot obtain a token or any data |
| Response hygiene | All answers carry no-store, nosniff and HSTS; none carries a server banner, cookie or cross-origin header; no stack, library or database detail appears |
| Admin portal | 38 routes walked: signed-out callers are redirected on all; 85 role-and-route combinations that must be refused are refused (403); every state-changing route refuses a missing or wrong CSRF token, a foreign or missing origin and a wrong content type; hostile query parameters and saved text are never reflected as markup; pages are no-store with a strict policy |
| Database | Every privileged function pins its search path and is closed to PUBLIC; none runs as a role that can log in (after F-M10-1); no platform role is a superuser or can create objects; only the key-lookup role bypasses row-level security; every table with an org_id has forced row-level security (audit log is guarded by grants and a definer function); the participant role cannot update or delete anything and inserts into four append-only tables only; reporting is read-only; billing writes only statements |
| Full automated suite | 32 files, 442 tests passed; lint and typecheck clean |

## Findings

| ID | Severity | Finding | Fix and proof |
|---|---|---|---|
| F-M10-1 | Low | The two price-coverage trigger functions added in M9 are privileged (SECURITY DEFINER) and were owned by the migration role, which can log in. Every other privileged function is owned by a role that cannot. | Migration 008 moves them to the non-login `ts_config` role (the schema `CREATE` right needed for the move is granted and withdrawn inside the migration). `m10-db-audit` fails if any privileged function is owned by a login role or any platform role can create objects. |
| F-M10-2 | Info | An unknown route answered `application/json`; every other error is `application/problem+json`. | Fixed; `m10-vapt-api` checks the content type of every error. |
| F-M10-3 | Low | There was no `.dockerignore`, so a build context would include the sandbox directory (generated private keys and database passwords), history and logs. The Dockerfile copies only named paths, so nothing leaked, but one future `COPY . .` would. | `.dockerignore` added; `ci-hygiene.test.ts` checks it and that the Dockerfile never copies the whole context and runs as a non-root user. |

## Observations (recorded, not changed)

* **O-M10-1, audit-write amplification (R-034).** Every refused request except rate-limited and oversized ones writes a row to the hash-chained audit log. A holder of a valid certificate can therefore turn up to the per-certificate request limit (default 100 per second) into serialised database writes. The rate limit, the alerts and the per-certificate suspension bound it, but the log grows and the chain serialises. Options: count refusals per actor per minute and audit the first N in full, with the rest counted in the security log and the request log (this trades audit completeness for availability, so it is the audit owner's decision).
* **O-M10-2, an encoded hyphen is the same route.** `/v1/signals/sim%2dswap/check` is decoded by the router and reaches the handler, which then refuses it because the signature was made for the other spelling. Harmless, recorded because it shows the signature binding doing real work.
* **O-M10-3, the audit log, porting and the signal registry have no row-level security** by design (append-only log read through a definer function; keyed routing hashes; global registry). The test pins this list so a new table without row-level security cannot appear unnoticed.

## What this does not show

An independent test; real telcos and real operator behaviour; real key management or HSM; the hosting that will terminate participant mutual TLS (and its WAF, DDoS protection and certificate revocation checking); the identity provider of the admin portal (a mock is used); the legal basis for the signals; load beyond the sandbox. Gates G1 to G10 in [`../release/human-gates.md`](../release/human-gates.md) remain open, and the platform remains not approved for live data.
