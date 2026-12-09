# Facts used in the film, and where they come from

Source for every row: https://telcosignal.khaw.cc (pages: intro, /authentication, /signals, /sandbox), read on 2026-12-09. The site is a sandbox: "synthetic data only. NOT approved for live data." The film claims no certification, compliance, pricing or performance beyond what the site states.

| In the film | Site wording (short) |
|---|---|
| One API, banks ask mobile-network questions for fraud prevention | "One API through which banks and other participants ask mobile-network questions for fraud prevention" |
| Three checks: certificate, token, signature | "Every request is authenticated three ways: a client certificate, a certificate-bound access token and a signed request." |
| Token "5 MIN MAX" | Access token lifetime at most 5 minutes (authentication page) |
| Every request carries consent | "Every request needs its own consent" (a `consentRef` field is required) |
| Three telcos, three languages (CAMARA / TEXT / AGGREGATOR) | Sandbox page: Telco A mock "CAMARA-style", Telco B "proprietary text protocol", Telco C "via aggregator" |
| Four results; FALSE only on an explicit no | TRUE, FALSE, UNAVAILABLE, NOT_SUPPORTED; "FALSE is returned only when the telco gave an explicit, valid negative" |
| Silence / garbage become UNAVAILABLE; 2 s budget | Sandbox: last digit 2 = no answer (timeout), 4 = malformed response; overall time budget 2 seconds; unavailable results "are not charged" |
| Request tags …01, …04, …02 | Sandbox: last digit 1 = positive, 4 = malformed, 2 = no answer |
| Eight signals | SIM swap, device swap, call forwarding, KYC match, number recycling, KYC tenure, device location, device roaming (signals page) |
| "Unknown is not safe" | Site tagline on the intro page |
| Phone prefix +6099900… | Reserved synthetic range for Telco A (sandbox page) |

One simplification: the film sends three separate requests, one per telco (as the sandbox's three number ranges imply). It does not show how the platform picks a telco for a number.
