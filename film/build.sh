#!/bin/sh
# Rebuild the Telco Signal API film from the library root (LIB), with this folder as the project.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
LIB=${LIB:-$HOME/lemo-opuscar}; export LIB   # the library clone; set LIB if it lives elsewhere
[ -f "$LIB/core/render/video.mjs" ] || { echo "Lemo-Opuscar library not found at $LIB: set LIB=<path>"; exit 1; }
[ "$(ffmpeg -version | sed -n '1s/^ffmpeg version [^0-9]*\([0-9]*\).*/\1/p')" -ge 7 ] || { echo "ffmpeg 7+ is required (6.x makes mux.sh reject the file)"; exit 1; }
[ -s "$HERE/fonts/Jost.ttf" ] || curl -fsSL -g -o "$HERE/fonts/Jost.ttf" "https://raw.githubusercontent.com/google/fonts/86aced91de05cd4f96a06838124cca45be337b2b/ofl/jost/Jost[wght].ttf"   # OFL font, not kept in git
cd "$LIB"; PY=.venv/bin/python
$PY core/tts/tts.py "$HERE/lines.json" "$HERE/voices"                 # voice (Kokoro, offline)
$PY core/tts/asr_check.py "$HERE/lines.json" "$HERE/voices" --model small         # whisper check, line by line
node core/render/events.mjs "$HERE"                                   # picture events → events.json
$PY "$HERE/mix.py"                                                    # score + ambience + foley + voice → mix.wav
$PY "$HERE/tools/subs.py" && $PY core/render/srt.py "$HERE/out/srt.json" "$HERE/subtitles_en.srt"
node core/render/readcheck.mjs "$HERE"                                # on-screen text stays long enough to read (fails the build if not)
node core/render/video.mjs "$HERE" --fps 24 --workers 3 --out "$HERE/out/video.mp4"
sh core/render/mux.sh "$HERE/out/video.mp4" "$HERE/mix.wav" "$HERE/telco-signal-api.mp4" 24 0
