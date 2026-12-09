"""Telco Signal API: sound design + mix. Run from the library root: .venv/bin/python <project>/mix.py
Layers: score (synthesised marimba / kalimba / glockenspiel / pizzicato bass / shaker), ambience beds, foley from events.json, voice (leads; everything else ducks)."""
import sys, os, json
import numpy as np, soundfile as sf, soxr
from scipy.signal import butter, sosfilt
D = os.path.dirname(os.path.abspath(__file__)); LIB = os.environ.get('LIB') or '/root/lemo-opuscar'; sys.path.insert(0, LIB)
from core.audio.sfx import SR, add, compress, limit, whoosh
rng = np.random.default_rng(7)
EV = json.load(open(os.path.join(D, 'events.json'))); DUR = float(EV['dur']); E = EV['ev']
N = int(DUR * SR); T = lambda d: np.arange(int(d * SR)) / SR
BEAT = 0.625; BAR = 2.5
def bp(x, lo, hi, o=2): return sosfilt(butter(o, [lo, min(hi, SR / 2 - 200)], 'band', fs=SR, output='sos'), x)
def lp(x, f, o=2): return sosfilt(butter(o, f, 'low', fs=SR, output='sos'), x)
def hp(x, f, o=2): return sosfilt(butter(o, f, 'high', fs=SR, output='sos'), x)
def nz(d): return rng.standard_normal(int(d * SR))
def ex(d, tau): return np.exp(-T(d) / tau)
def nrm(x, p=1.0): m = np.abs(x).max(); return x * (p / m) if m > 0 else x
def mf(n): return 440 * 2 ** ((n - 69) / 12)
N_ = {'D': 2, 'E': 4, 'F#': 6, 'G': 7, 'A': 9, 'B': 11}
def note(name, octv): return 12 * (octv + 1) + N_[name]
# ---- instruments (all synthesised)
def marimba(m, d=1.2, v=1.0):
    f = mf(m); t = T(d); x = np.sin(2 * np.pi * f * t) * np.exp(-t / (.5 if m > 55 else .8)) + .28 * np.sin(2 * np.pi * 4 * f * t) * np.exp(-t / .09) + .1 * np.sin(2 * np.pi * 9.2 * f * t) * np.exp(-t / .03)
    x += hp(nz(d), 1500) * np.exp(-t / .004) * .12
    return x * v
def kalimba(m, d=1.0, v=1.0):
    f = mf(m); t = T(d); x = np.sin(2 * np.pi * f * t) * np.exp(-t / .55) + .22 * np.sin(2 * np.pi * 5.4 * f * t) * np.exp(-t / .12) + .08 * np.sin(2 * np.pi * 8.1 * f * t) * np.exp(-t / .05)
    x += hp(nz(d), 3000) * np.exp(-t / .003) * .1
    return x * v
def glock(m, d=1.8, v=1.0):
    f = mf(m); t = T(d); return v * (np.sin(2 * np.pi * f * t) * np.exp(-t / 1.0) + .35 * np.sin(2 * np.pi * 2.76 * f * t) * np.exp(-t / .5) + .18 * np.sin(2 * np.pi * 5.4 * f * t) * np.exp(-t / .25))
def bass(m, d=.7, v=1.0):
    f = mf(m); t = T(d); return lp(v * (np.sin(2 * np.pi * f * t) + .45 * np.sin(4 * np.pi * f * t) + .2 * np.sin(6 * np.pi * f * t)) * np.exp(-t / .22), 900)
def shaker(v=1.0): d = .09; return bp(nz(d), 5500, 9500) * ex(d, .02) * v
def block(f=1500, v=1.0): d = .1; t = T(d); return v * (np.sin(2 * np.pi * f * t) * np.exp(-t / .018) + .3 * np.sin(2 * np.pi * f * 2.3 * t) * np.exp(-t / .01))
def relay(v=1.0): d = .09; t = T(d); return v * (hp(nz(d), 2500) * ex(d, .004) + .5 * np.sin(2 * np.pi * 1200 * t) * ex(d, .012))
def thump(f=70, d=.35, v=1.0): t = T(d); return v * (np.sin(2 * np.pi * (f + 40 * np.exp(-t / .03)) * t) * np.exp(-t / .09) + lp(nz(d), 400) * np.exp(-t / .03) * .3)
def sm(*xs):
    n = max(len(x) for x in xs); return sum(np.pad(x, (0, n - len(x))) for x in xs)
# ---- buses
mus = np.zeros((N, 2)); amb = np.zeros((N, 2)); fol = np.zeros((N, 2)); voc = np.zeros((N, 2))
def M(x, t, g=1.0, pan=0.0): add(mus, x, t, g, pan)
ev = lambda ty: [e['t'] for e in E if e['type'] == ty]
lines = json.load(open(os.path.join(D, 'lines.json'))); dur = json.load(open(os.path.join(D, 'voices', 'dur.json')))
line = {l['id']: l['t'] for l in lines}
TELCO, SIG, EXTRUDE, PULL, LEGEND = ev('telco'), ev('pop'), ev('extrude'), ev('pull')[0], ev('legend')[0]
SIL0 = line['L6'] + dur['L6']                                  # the real silence: from the end of "or silence"
SIL1 = [e['t'] for e in E if e['type'] == 'land' and e['n'] == 1][0]   # to the amber cube; no music, no bed, only the timer ticks
# ---- score: D major pentatonic, 96 BPM (beat .625 s), bars from t = 0
M(marimba(note('D', 4), 2.0), EXTRUDE[0] + .1, .5)                                                  # the question
pat = [note('D', 4), note('A', 4), note('B', 4), note('A', 4), note('F#', 4), note('A', 4), note('E', 4), note('A', 4)]
def bed(t0, t1, kal=.22, shk=.05, bas=.5, blk=.12):
    t = t0; bar0 = int(np.ceil(t0 / BAR - 1e-6))
    for b in range(bar0, int(t1 / BAR) + 1):
        for q in range(8):
            tt = b * BAR + q * BEAT / 2
            if tt < t0 or tt >= t1: continue
            M(kalimba(pat[q] + (0 if b % 4 < 2 else (-2 if q % 2 == 0 else 0)), .9, kal * (1 if q % 2 == 0 else .7)), tt, 1, -.2 if q % 2 == 0 else .2)
            if shk: M(shaker(shk * (1 if q % 2 else .6)), tt, 1, .3 if q % 2 else -.3)
        if bas:
            for q, r in zip((0, 2), [(note('D', 2), note('A', 2)), (note('B', 1), note('G', 2))][b % 4 // 2]):
                tt = b * BAR + q * BEAT
                if t0 <= tt < t1: M(bass(r, .7, bas), tt, 1, 0)
        if blk:
            for q in (1, 3):
                tt = b * BAR + q * BEAT
                if t0 <= tt < t1: M(block(1500 if q == 1 else 1100, blk), tt, 1, .15)
bed(2 * BAR, 4 * BAR, kal=.2, shk=.04, bas=0, blk=0); bed(4 * BAR, SIL0 - .1, kal=.22, shk=.05, bas=.5, blk=.1)
for i, tt in enumerate(TELCO): M(glock(note(['A', 'D', 'F#'][i], 5 + (i > 0)), 1.8, .22), tt + .02, 1, -.3 + .3 * i)   # one note per telco
M(marimba(note('D', 3), 2.5, .7), SIL1, 1, 0)                                           # the first sound after the silence
bed(14 * BAR, line['L9'] - .2, kal=.17, shk=.04, bas=.45, blk=.08)
for i, tt in enumerate(SIG):            # one marimba note per signal icon, climbing the scale
    M(marimba(note(['D', 'E', 'F#', 'A', 'B', 'D', 'E', 'F#'][i], 4 + (i > 4)), 1.2, .55 if i < 5 else .3), tt, 1, -.3 + .085 * i)
for i, tt in enumerate([PULL - .1 + .3 * q for q in range(4)]): M(glock(note(['D', 'F#', 'A', 'D'][i], 5 + (i == 3)), 2.2, .25), tt, 1, -.3 + .2 * i)  # pull-out arpeggio
for m, g in [(note('D', 3), .4), (note('A', 3), .3), (note('F#', 4), .22)]: M(np.sin(2 * np.pi * mf(m) * T(6)) * np.minimum(1, T(6) / .4) * np.exp(-T(6) / 3), EXTRUDE[1], g, 0)   # the long tone under the title
M(glock(note('D', 6), 3.0, .3), LEGEND, 1, .2)
# ---- ambience (very low): room tone, city hum, server hum, wind
def brown(d): w = np.cumsum(nz(d)); w -= np.linspace(w[0], w[-1], len(w)); return nrm(hp(w, 20))
def bedlayer(x, t0, t1, g, f=1.0):
    n = len(x); env = np.ones(n); a = int(f * SR); env[:a] = np.linspace(0, 1, a); env[-a:] = np.linspace(1, 0, a); add(amb, x * env, t0, g, 0)
bedlayer(lp(brown(DUR), 260) * .5, 0, DUR, .05, 1.5)
bedlayer(bp(nz(6), 400, 1800) * .25 + lp(brown(6), 300) * .3, 3.0, 9.0, .05)             # city hum around the bank
bedlayer(lp(np.sin(2 * np.pi * 96 * T(8)) + .4 * np.sin(2 * np.pi * 192 * T(8)) + .3 * brown(8), 600), 10.2, 18.2, .05)   # server room
bedlayer(bp(nz(14), 500, 2500) * (.5 + .5 * np.sin(2 * np.pi * .13 * T(14))) * .25, 18.0, 31.0, .04)                      # wind over the telco towers
bedlayer(lp(brown(5), 300) * .4, 34.0, 40.0, .05)
# ---- foley from the picture's events
for e in E:
    t, ty, n = e['t'], e['type'], e.get('n', 0)
    if SIL0 < t < SIL1 and ty != 'tick': continue
    if ty == 'extrude': add(fol, thump(95, .3, .35), t, .5, 0)
    elif ty == 'sink': add(fol, nrm(lp(nz(.5), 1200) * np.linspace(1, 0, int(.5 * SR))) * .3, t, .25, 0)
    elif ty in ('rise', 'telco'): add(fol, thump(110, .4, .5), t, .5, 0); add(fol, lp(nz(.5), 900) * np.sin(np.pi * T(.5) / .5) * .35, t, .3, 0)
    elif ty == 'plink': add(fol, glock(note('A', 5), .6, .35), t, .5, 0)
    elif ty == 'draw': add(fol, bp(nz(3.0), 2500, 7000) * np.linspace(0, 1, int(3.0 * SR)) * .12, t, .5, 0)
    elif ty in ('whoosh', 'pull'): add(fol, whoosh(.45, .5), t, .45, 0)
    elif ty == 'cut': add(fol, relay(.7), t, .5, 0)
    elif ty in ('slide', 'legend'): add(fol, nrm(bp(nz(.45), 800, 5000) * np.linspace(1, 0, int(.45 * SR)) ** 1.5) * .5, t, .45, 0)
    elif ty == 'gate': add(fol, relay(1.0), t, .8, 0); add(fol, relay(.7), t + .07, .6, 0); add(fol, glock(note(['D', 'A', 'D'][n], 5 + (n == 2)), .8, .3), t + .03, .5, 0)
    elif ty == 'stamp': add(fol, thump(65, .45, 1.0), t, .9, 0); add(fol, relay(.8), t, .5, 0)
    elif ty == 'plug': add(fol, relay(1.0), t, .8, 0); add(fol, block(1900, .7), t + .02, .5, 0)
    elif ty == 'land':
        if n == 0: add(fol, sm(glock(note('A', 5), 1.0, .5), thump(70, .35, .6)), t, .9, 0); add(fol, glock(note('D', 6), 1.0, .3), t + .09, .6, 0)
        elif n in (1, 2): add(fol, sm(thump(58, .5, 1.0), block(700, .7)), t, .8, 0)
        else: add(fol, sm(block(1000, 1.0), thump(75, .3, .6)), t, .8, 0)
    elif ty == 'scramble': add(fol, nrm(hp(nz(.12), 2500) * ex(.12, .03)) * .5, t, .35 * rng.uniform(.5, 1), rng.uniform(-.5, .5))
    elif ty == 'crumble': add(fol, nrm(lp(nz(.7), 1800) * ex(.7, .18)) * .5, t, .5, 0)
    elif ty == 'tick': add(fol, block(1750, .6), t, .55, .2)
# ---- voice (leads), then duck everything else under it
for l in lines:
    y, sr = sf.read(os.path.join(D, 'voices', l['id'] + '.wav')); y = y.mean(1) if y.ndim > 1 else y
    y = soxr.resample(y, sr, SR); y = compress(nrm(y, .9), thr=.3, ratio=3); add(voc, y, l['t'], .9, 0)
env = np.abs(voc[:, 0]); env = np.convolve(env, np.ones(int(.12 * SR)) / int(.12 * SR), 'same'); act = np.clip(env / .02, 0, 1); act = np.convolve(act, np.ones(int(.25 * SR)) / int(.25 * SR), 'same')
duck_m = 1 - .6 * act; duck_a = 1 - .5 * act; duck_f = 1 - .3 * act
t = np.arange(N) / SR; gate = 1 - np.clip(np.minimum((t - SIL0) / .15, (SIL1 - t) / .25), 0, 1)       # silence: bed and music out, then back
mix_ = voc * 1.15 + mus * .55 * duck_m[:, None] * gate[:, None] + amb * .8 * duck_a[:, None] * gate[:, None] + fol * .9 * duck_f[:, None]
for c in range(2): mix_[:, c] = limit(mix_[:, c], .95)
sf.write(os.path.join(D, 'mix.wav'), mix_.astype(np.float32), SR)
rms = lambda a, b, x=mix_: round(20 * np.log10(np.sqrt((x[int(a * SR):int(b * SR)] ** 2).mean()) + 1e-9), 1)
print('mix.wav', DUR, 's | voice', rms(4.5, 8.5), 'dB | gap before the amber cube', rms(30.9, 33.4), 'dB (ticks only) | after', rms(33.5, 34.0), 'dB')
