"""timeline.js SUBS → out/srt.json for core/render/srt.py, and a hold-time check. Run from anywhere."""
import json, os, subprocess
D = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
subs = json.loads(subprocess.check_output(['node', '-e', "import('./timeline.js').then(m=>console.log(JSON.stringify(m.SUBS)))"], cwd=D))
os.makedirs(os.path.join(D, 'out'), exist_ok=True)
json.dump([{'t0': s['t0'], 't1': s['t1'], 'text': s['text']} for s in subs], open(os.path.join(D, 'out', 'srt.json'), 'w'), indent=1)
for s in subs:
    need = max(1.8, len(s['text'].split()) / 2.6 + .3)
    print(s['id'], 'hold %.2f s' % (s['t1'] - s['t0']), 'OK' if s['t1'] - s['t0'] >= need else 'SHORT (want %.2f)' % need, s['text'])
