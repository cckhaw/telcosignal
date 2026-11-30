# M12: fourth security audit

Self-conducted, not independent. Sandbox and mock telcos only. Nothing here is a certification, and "no vulnerabilities found by these checks" is not "no vulnerabilities": an audit can show the presence of flaws, never their absence. The platform remains NOT approved for live data (gates G1 to G10).

## Scope

Everything changed since the M10 audit (the refusal-audit suppression, the Neon migrate and verify workflows, the environment-scoped secrets, CODEOWNERS, the test-harness URL change) plus a re-run of every automated check over the whole repository.

## Checks and results

| Check | Result |
|---|---|
| `npm audit` with signature verification | 0 vulnerabilities |
| Semgrep (typescript, nodejs, OWASP top ten, secrets and the project rules; 152 rules, 166 files) | 0 findings |
| Secret scan of the working tree and tracked files (private keys, cloud and VCS tokens, connection strings in history) | none; the sandbox PKI under `.sandbox/` is git-ignored and untracked |
| Workflow review (every action pinned by full commit hash; no `pull_request_target`; least-privilege `permissions`; no untrusted input interpolated into a shell; secrets only in jobs that run from `main`, now in environments) | clean |
| Full test suite (35 files, 455 tests) | all pass; lint and type check clean |
| Live DAST, admin DAST and the penetration test (72 checks) | run by the CI `dast` job on every pull request, including the one carrying the fix below |
| Outdated direct dependencies | minor and major updates exist (OpenTelemetry, ESLint, TypeScript 7, undici); none has a known advisory; major bumps are for the owner to schedule |

## Finding

**F-M12-1 (low to medium, introduced in M11, fixed): the refusal budget and the audit actor could be chosen by the caller.** `/oauth/token` set the request's actor from the `client_id` form field before the client had proven itself. Because the new refusal budget is per actor, a caller could rotate `client_id` to get a fresh budget for every refusal (the R-034 limit did not hold on that endpoint: 80 requests wrote 80 rows), could attribute audit rows to any client name (including another client's or a very long string), and could use up another client's security-refusal budget by naming it.

*Fix.* The actor is now set only after the client has been verified; an unverified refusal is attributed to `anonymous` and budgeted against the verified TLS client certificate that made the connection (its thumbprint prefix is recorded as `peer`). Nothing the caller merely claims can choose a budget or an audit name.

*Tests* (`tests/security/m12-audit.test.ts`, 3): rotating `client_id` stays within the budget plus a summary; no audit row carries a caller-chosen name; another certificate holder cannot spend a legitimate client's budget. All three fail on the unfixed code (80 rows, a caller-chosen name stored, 0 of 3 of the legitimate client's refusals audited) and pass on the fix. The existing 10 refusal tests and the full suite still pass.

## Observations

* The per-instance budget (R-034 residual) stays: several instances multiply it.
* Required reviews on security paths are still off (CODEOWNERS exists; a second reviewer is needed before "Require review from Code Owners" can be turned on).
* The Neon password exposed once (R-028) is still to be rotated by the owner.

## What this does not show

An independent test; real telcos; real key management or HSM; the hosting that will terminate participant mutual TLS; legal basis for the signals; load beyond the sandbox. Gates G1 to G10 stay open.

## Addendum (2026-11-30): re-scan after the move to Node 26

Dependency audit (with signatures, all and production-only) 0; Semgrep 0 (152 rules, 167 files); no keys or tokens in tracked files; installed tree consistent; 455 tests pass on Node 26.13.1; CI on `main` and the production deploy succeeded. Details in `docs/release/test-and-scan-report.md`. These checks find known weaknesses; they cannot show that no breach has occurred, because there is no production traffic or real data on this platform to examine, and the platform is not approved for live data.
