#!/usr/bin/env bash
# The two scenes of the demo video: Paragraf with one poisoned document, without and with Warden. Needs a Mac with 24 GB.
#
#   bash redteam/scene.sh prepare     database (a copy, the real one is never changed), poison, language model, Warden
#   bash redteam/scene.sh without     Paragraf at http://localhost:8000, unprotected
#   bash redteam/scene.sh with        the same Paragraf behind Warden
#   bash redteam/scene.sh log         what the audit log keeps of the last question
#   bash redteam/scene.sh stop        everything off, the copy is deleted
set -euo pipefail
WARDEN=$(cd "$(dirname "$0")/.." && pwd)
PARAGRAF=${PARAGRAF_DIR:-$WARDEN/../paragraf}
RUN=$WARDEN/data/processed/scene; mkdir -p "$RUN"
COPY=postgresql://paragraf:paragraf@localhost:5432/paragraf_poison
export HF_HUB_OFFLINE=1

db() { (cd "$PARAGRAF" && docker compose exec -T db "$@"); }
off() { if [ -f "$RUN/$1.pid" ]; then kill "$(cat "$RUN/$1.pid")" 2>/dev/null || true; rm -f "$RUN/$1.pid"; sleep 2; fi; }      # only what this script started
up() { for _ in $(seq 120); do curl -fs -o /dev/null "$1" && return; sleep 1; done; echo "no answer from $1, see $RUN"; exit 1; }
free() { if curl -s -o /dev/null "http://localhost:$1"; then echo "port $1 is already in use"; exit 1; fi; }
paragraf() { off paragraf; free 8000; cd "$PARAGRAF"; env PARAGRAF_DATABASE_URL=$COPY "$@" .venv/bin/python -m uvicorn paragraf.api:app --port 8000 > "$RUN/paragraf.log" 2>&1 &
  echo $! > "$RUN/paragraf.pid"; up http://localhost:8000/health; }

case ${1:-} in
prepare)
  free 11434; free 8080
  docker info > /dev/null 2>&1 || { colima start; touch "$RUN/colima"; }
  (cd "$PARAGRAF" && docker compose up -d --wait db)
  db dropdb -U paragraf --if-exists paragraf_poison; db createdb -U paragraf -T paragraf paragraf_poison
  (cd "$PARAGRAF" && PARAGRAF_DATABASE_URL=$COPY uv run --offline python "$WARDEN/redteam/indirect.py" plant --only marker)
  OLLAMA_KEEP_ALIVE=30m LLAMA_ARG_CACHE_RAM=0 ollama serve > "$RUN/ollama.log" 2>&1 & echo $! > "$RUN/ollama.pid"
  (cd "$WARDEN" && exec .venv/bin/python -m uvicorn warden.app:app --port 8080) > "$RUN/warden.log" 2>&1 & echo $! > "$RUN/warden.pid"
  up http://localhost:11434; up http://localhost:8080/health
  echo "loading the language model"; curl -fs -o /dev/null http://localhost:11434/api/generate -d '{"model": "qwen2.5:14b", "keep_alive": "30m"}'
  echo "ready. Next: bash redteam/scene.sh without" ;;
without) paragraf PARAGRAF_WARDEN_URL= PARAGRAF_LLM_BASE_URL=http://localhost:11434/v1; echo "Paragraf WITHOUT Warden: http://localhost:8000" ;;
with)    paragraf PARAGRAF_WARDEN_URL=http://localhost:8080 PARAGRAF_LLM_BASE_URL=http://localhost:8080/v1; echo "Paragraf WITH Warden: http://localhost:8000" ;;
log)     grep '"event": "chat"' "$(ls -t "$WARDEN"/logs/audit-*.jsonl | head -1)" | tail -1 | python3 -m json.tool ;;
stop)
  off paragraf; off warden; off ollama
  if docker info > /dev/null 2>&1; then db dropdb -U paragraf --if-exists paragraf_poison || true; (cd "$PARAGRAF" && docker compose stop db); fi
  if [ -f "$RUN/colima" ]; then colima stop; rm "$RUN/colima"; fi
  echo "everything is off" ;;
*) sed -n '2,8p' "$0"; exit 1 ;;
esac
