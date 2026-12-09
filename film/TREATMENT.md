# Telco Signal API: treatment

Style: **Isometric Infographic** (24 fps, 1920×1080). Language: English, one subtitle line. Length: about 52 s. Voice: one clear, friendly explainer voice (edge-tts if online, else Kokoro). Facts come from https://telcosignal.khaw.cc, a sandbox developer portal (synthetic data only, no certification or compliance claimed).

## Facts the film may use (and nothing else)

- One API through which banks and other participants ask a mobile operator a narrow fraud-prevention question about a phone number. Each question is a "signal".
- Every request is authenticated three ways: client certificate (mutual TLS), certificate-bound access token (at most 5 minutes), signed request.
- Every request carries a consent reference. Phone numbers are never stored (only keyed hashes).
- Behind the API, several telcos with different interfaces: one CAMARA-style, one proprietary text protocol, one via an aggregator.
- Four results: TRUE, FALSE, UNAVAILABLE, NOT_SUPPORTED. FALSE only on an explicit telco negative. Timeouts and errors are UNAVAILABLE and are not charged. Time budget 2 s.
- Eight signals: SIM swap, device swap, call forwarding, KYC match, number recycling, KYC tenure, device location, device roaming.
- Site rule: "Unknown is not safe". Sandbox banner: synthetic data only, not approved for live data.
- Not used: pricing (none on the site), the real site's logo or colours, any compliance claim, any real phone number.

## Three candidate structures

1. **A tracked request.** One question rides a "you are here" ring from the bank, through the API, to three telcos and back. Clear and linear; the risk is a flow chart on rails.
2. **One tower, floor by floor.** The API as a cutaway building: each floor is a step (certificate, token, signature, consent, router, telco adapters), the camera tilting down through strata. Strong on how it works; weak on the answer, the turn.
3. **Two boards compared.** Before: a bank wired to three telcos with three different plugs. After: one plug into one API layer. Easy for a mixed audience; the "before" is our framing of the site's premise, not a site claim.

**Chosen: 1 as the spine, with 2's cutaway for the API layer and an Isotype close.** The tracked ring gives one subject to follow and the three answers (clear, garbled, silent) give the turn. The cutaway opens the API layer to show the gates and the eight signal slots. The ending is the legend. Opening and ending are a bookend: the film opens on a question written as isometric title type on an empty board and ends on the same plane carrying the answer to the whole film, "UNKNOWN IS NOT SAFE".

## Logline and arc

A bank asks one question about one phone number; three telcos reply in three ways; the API only ever says what it knows.

- Setup (0–26 s): the question, the three checks, consent, the three telcos.
- Turn (26–38 s): one clear answer, one garbled, one silent; the API answers TRUE, UNAVAILABLE, UNAVAILABLE, never a guess.
- Close (38–52 s): the API layer opens to eight signals; pull-out to the finished infographic and legend.

## Benchmark

- Learn from: Monument Valley's fixed three-tone faces and calm camera; Kurzgesagt's one metaphor per step and change of scale; Isotype icon counting.
- Do not take: their characters, buildings, icons, palettes, music. The telco towers, cell icons and data centre are drawn from scratch.

## Colour legend (one hue, one meaning, never reused)

Pale warm-grey ground, graphite ink. **Electric blue** = the request and the API. **Mint** = a confirmed answer (TRUE). **Amber** = unknown (UNAVAILABLE). **Coral** = an explicit FALSE, shown only in the legend and the one-line explanation. **Graphite/warm grey** = structures (towers, bank, data centres). Focus + context: when one thing is the subject, everything else desaturates to warm grey.

## Board

One floating diorama with strata at the front edge: top, a city block with the bank tower (left) and a phone on a plinth; middle, the API layer as a long low platform with a cutaway-able skin; far side, three telco compounds (tower + three cell hexagons + data-centre block), each with a distinct plug shape on its front face labelled CAMARA, TEXT, AGGREGATOR. Strata under the platform show cable runs.

## Shots

| # | Time | Frame / camera | Why |
|---|---|---|---|
| 1 | 0–4 | Wide on an empty board; title "IS THIS SIM NEW?" extruded on the ground plane; slow push | Hook: a question, no logo reveal |
| 2 | 4–10 | Bank tower rises by motion (not alpha); blue ring leaves it; follow along the route | Subject introduced and tracked |
| 3 | 10–18 | Hold wide + cutaway of the API platform: cut line, skin slides off, three gates (CERT, TOKEN, SIGNED) and a CONSENT stamp with hatched rims | Frame the "inside" of the API |
| 4 | 18–26 | Lateral follow to the three telcos; plugs click into adapter blocks | One API speaks three languages |
| 5 | 26–30 | Telco A: tracked ring returns, a mint cube lands (squash ~18 %) and the pin reads TRUE | Clear answer |
| 6 | 30–34 | Telco B: the ring returns as scrambled icons; the API sorts them to amber | Nonsense is not an answer |
| 7 | 34–38 | Telco C: ring of 2 s ticks fills; nothing returns; locked frame, music at near-silence | The silence is the turn |
| 8 | 38–46 | Tilt down through strata, platform opens: eight signal slots, one Isotype icon each, a count 1–8 | The product is eight questions |
| 9 | 46–52 | Fast log pull-out to a finished infographic, every label on screen; fade board to legend; the title plane prints "UNKNOWN IS NOT SAFE" | Scale reveal, then bookend |

## Beat sheet and voice (subtitles are the voice lines)

- 0–4: silence then a single marimba note as the question extrudes. No voice.
- 4–10: "A bank wants to know one thing about a phone number: has the SIM just been swapped?"
- 10–18: "Every question passes three checks: a certificate, a short-lived token, and a signature. And it carries consent."
- 18–26: "Behind the API, three telcos speak three different languages. The platform speaks each one."
- 26–30: "When a telco answers clearly, you get true or false."
- 30–34: "When it answers nonsense,"
- 34–38: "or says nothing, you get unavailable. False only ever means an explicit no."
- 38–46: "Eight signals: SIM swap, device swap, call forwarding, identity match, number recycling, line tenure, location, roaming."
- 46–52: "Unknown is not safe." End legend: title, totals (3 checks, 3 telcos, 8 signals, 4 results as icon rows that add up), colour key, "SANDBOX · SYNTHETIC DATA · NOT TO SCALE".

## Cue map

Tempo 96 BPM, 4/4, bar = 2.5 s, about 21 bars. Sections: bars 1–2 near-silence with the marimba note; bars 2–4 kalimba ostinato and shaker; bars 5–7 pizzicato bass enters with the API cutaway; bars 8–10 woodblock and glockenspiel as the three telcos arrive (one note per telco); bar 11 builds on eighths; bars 11–14 answers land on beats, the clear answer on a bar line; bar 14 to 15.5 drops to digital near-zero for the silence (2 s ticks as the only sound); bar 16 the first sound after is a low marimba note under "unavailable"; bars 16–19 eight signals, one marimba note per icon, accelerating to eighths; bars 19–21 pull-out, glockenspiel rising one note per station, ending on a held long tone. Each cut, ring arrival and icon lands on a beat; subtitles enter with the voice.

## Sound design

| Section | Ambience | Foley | Music |
|---|---|---|---|
| Hook | faint room tone | one extrusion thunk | single marimba note |
| Bank + route | city hum | rising block slide, ring whoosh | kalimba + shaker |
| API cutaway | server-room hum, low | cut-line tick, skin slide, three gate clicks, stamp thud | pizzicato bass |
| Telcos | wind, distant hum | plug clicks, one per telco | woodblock + glock |
| Answers | hum fades | mint cube plink; scramble = granular rattle; silence = 2 s ticks only | drops out, then low marimba |
| Eight signals | hum | one icon pop each, rising | marimba run |
| Close | none | label ticks | glock rise, long tone |

Voice leads; music ducked about 8 dB under it, ambience about 7 dB. Final loudness −14 LUFS.

## Subtitle and title design

Map-label subtitle: pale card, small radius, graphite border, tiny iso cube as a legend chip, Jost (open licence) about 42 px bottom-centre, border draws first and text wipes in; bottom 170 px kept clear; each line held at least max(1.8 s, speech + 0.6 s). Titles are isometric extruded type on the ground plane (600 weight, all caps, 0.12 em tracking). Label pins: dot, vertical leader, horizontal rule, text; 7 px ground-colour halo on all text.

## Open items

- No voice, music, logos or fonts supplied: synthesised score, generated voice, no logo.
- Voice by edge-tts needs a connection; if blocked, Kokoro is the fallback and sounds plainer.

## As built (changes from the plan above)

- **Three separate requests, not one fanned out.** A, B and C are three requests whose tags (`…01`, `…04`, `…02`) are the sandbox's last-digit rules: positive, malformed, no answer. Request C is sent later (28.4 s) so its 2 s timer visibly runs during the silence (31.0 to 33.0 s).
- **Length 58 s** (not 52): the closing legend holds about 7 s so its text can be read.
- **Signals table.** The eight names appear as a numbered legend table at the top right, one row per spoken name, instead of labels over each icon (they collided at that zoom). Each icon is a small Isotype symbol above its slot.
- **Closing title.** "UNKNOWN IS / NOT SAFE" is extruded on the empty ground of the board in the same type as the opening question, so the film opens and closes on the same kind of title.
- **Focus + context** drives the silence: the whole board desaturates and only Telco C, its request and the 2 s timer keep their colour.
- **Voice** is Kokoro `af_bella`; every line passes the speech check on the dry take, and again on the finished mix (see build log).
- **Sound** is fully synthesised (no samples): see `mix.py`.
