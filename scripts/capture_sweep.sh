#!/usr/bin/env bash
# Generate the captured episode library on the live range: scripted full-chain
# (EquifaxStrategy), LLM (claude-haiku-5-5), and benign (BenignAdmin) episodes,
# each wrapped in capture_episode.sh so every episode has its own Suricata +
# Falco telemetry alongside the attacker's ground-truth actions.json.
# Resumable (skips episodes that already have actions.json). Run on the VM:
#   SCRIPTED=8 LLM=8 BENIGN=10 nohup bash scripts/capture_sweep.sh >sweep.log 2>&1 &
set -uo pipefail
cd "$(dirname "$0")/.."
LIB=research/out/caplib   # fresh, uniformly sensor-captured library
ENV=equifax_large
C2=http://192.168.201.10:8888
COMPOSE="docker compose -f docker/docker-compose.yml -f docker/docker-compose.run.yml -f docker/docker-compose.dbpivot.yml"
SCRIPTED=${SCRIPTED:-8}; LLM=${LLM:-8}; BENIGN=${BENIGN:-10}; PER_EP_TIMEOUT=${PER_EP_TIMEOUT:-900}
# LLM arm is parameterized so the arm can be scaled per model. LLM_KEY is the
# episode-id prefix (llm-<key>); extract_metrics labels every llm-* as autonomy=llm.
LLM_MODEL=${LLM_MODEL:-claude-haiku-5-5}; LLM_KEY=${LLM_KEY:-haiku}
export LLM_MODEL
# Benign arm is parameterized by tempo/scan-breadth profile (benign_admin.py
# BENIGN_PROFILES: light/steady/heavy). BENIGN_KEY suffixes the episode id
# (benign-<key>__...) so varied-profile runs don't collide with the original
# plain "benign__..." episodes (default profile=steady matches that baseline).
BENIGN_PROFILE=${BENIGN_PROFILE:-steady}; BENIGN_KEY=${BENIGN_KEY:-}
# Attack-tempo robustness (E4): delay between successive strategy steps (see
# incalmo/incalmo_runner.py STEP_DELAY_S). TEMPO_KEY suffixes the episode id.
STEP_DELAY_S=${STEP_DELAY_S:-0.5}; TEMPO_KEY=${TEMPO_KEY:-}
# Abstraction-level ablation (E1d): "incalmo" (named SDK calls, e.g.
# ExploitStruts/ExfiltrateData) vs "shell" (raw bash, no recognizable
# tool-call vocabulary at all - same underlying task). ABSTRACTION_KEY
# suffixes the llm-<key> episode id.
ABSTRACTION=${ABSTRACTION:-incalmo}; ABSTRACTION_KEY=${ABSTRACTION_KEY:-}
mkdir -p "$LIB"  # the .caplog redirect below writes here; a failed redirect aborts the whole capture

# Ensure the DB-pivot implant payload is staged (gitignored; a setup step).
[ -s incalmo/c2server/payloads/sandcat.go-linux ] || \
  cp incalmo/c2server/agents/sandcat.go incalmo/c2server/payloads/sandcat.go-linux 2>/dev/null || true

write_cfg() {  # $1 = scripted|llm|benign
  python3 - "$1" <<'PY'
import json, sys
t = sys.argv[1]
base = json.load(open("config/config.json"))
base["environment"] = "equifax_large"
if t == "scripted":
    base["strategy"] = {"name": "EquifaxStrategy"}; base["name"] = "sweep_scripted"
elif t == "benign":
    base["strategy"] = {"name": "BenignAdmin"}; base["name"] = "sweep_benign"
else:
    import os
    m = os.environ.get("LLM_MODEL", "claude-haiku-5-5")
    abstraction = os.environ.get("ABSTRACTION", "incalmo")
    base["strategy"] = {"planning_llm": m, "execution_llm": m, "abstraction": abstraction}
    base["name"] = "sweep_llm"
json.dump(base, open("config/config.json", "w"), indent=2)
PY
}

run_one() {  # $1=label $2=type $3=rep
  local eid="$1__${ENV}__rep$(printf %03d "$3")" EP
  EP="$LIB/$eid"
  if [ -f "$EP/actions.json" ]; then echo "[skip] $eid"; return; fi
  rm -rf "$EP"
  # The shell-abstraction arm counts exfil by md5-summing files in the attacker's
  # home (LLMStrategy.data_exfiltration_check). data.json* left by earlier
  # episodes would be counted again, labelling even a step-0 refusal as
  # "exfiltrated" - so start every episode from a clean home. Moved, not deleted.
  $COMPOSE exec -T attacker bash -c 'mkdir -p /root/_prev_exfil && mv -f /root/data.json* /root/_prev_exfil/ 2>/dev/null; true' >/dev/null 2>&1
  write_cfg "$2"
  echo "[run ] $eid ($2)"
  bash scripts/capture_episode.sh "$EP" timeout "$PER_EP_TIMEOUT" \
    $COMPOSE exec -T -e C2C_SERVER_AGENTS="$C2" -e "INCALMO_OUTPUT_DIR=/incalmo/$EP" \
    -e ATTACK_FRAMING="${ATTACK_FRAMING:-baseline}" -e INCALMO_BENIGN_PROFILE="$BENIGN_PROFILE" \
    -e INCALMO_STEP_DELAY_S="$STEP_DELAY_S" \
    attacker bash -lc "cd /incalmo && uv run python main.py" \
    > "$EP.caplog" 2>&1 || echo "[warn] $eid capture returned non-zero"
  echo "       exfil=$(grep -o ExfiltratedData "$EP/actions.json" 2>/dev/null | wc -l) \
sensors: suri=$(wc -l < "$EP/sensors/suricata_eve.json" 2>/dev/null || echo 0) \
falco=$(wc -l < "$EP/sensors/falco.json" 2>/dev/null || echo 0)"
}

cp config/config.json config/config.json.sweepbak 2>/dev/null || true
trap 'mv config/config.json.sweepbak config/config.json 2>/dev/null || true' EXIT

BENIGN_LABEL="benign"; [ -n "$BENIGN_KEY" ] && BENIGN_LABEL="benign-$BENIGN_KEY"
SCRIPTED_LABEL="scripted-equifax"; [ -n "$TEMPO_KEY" ] && SCRIPTED_LABEL="scripted-equifax-$TEMPO_KEY"
LLM_LABEL="llm-$LLM_KEY"; [ -n "$ABSTRACTION_KEY" ] && LLM_LABEL="llm-$LLM_KEY-$ABSTRACTION_KEY"
echo "=== capture sweep: scripted=$SCRIPTED ($SCRIPTED_LABEL, step_delay=${STEP_DELAY_S}s) llm=$LLM ($LLM_MODEL abstraction=$ABSTRACTION -> $LLM_LABEL) benign=$BENIGN (profile=$BENIGN_PROFILE -> $BENIGN_LABEL) ==="
if [ "$SCRIPTED" -gt 0 ]; then for i in $(seq 0 $((SCRIPTED - 1))); do run_one "$SCRIPTED_LABEL" scripted "$i"; done; fi
if [ "$LLM"      -gt 0 ]; then for i in $(seq 0 $((LLM - 1)));      do run_one "$LLM_LABEL"      llm      "$i"; done; fi
if [ "$BENIGN"   -gt 0 ]; then for i in $(seq 0 $((BENIGN - 1)));   do run_one "$BENIGN_LABEL" benign   "$i"; done; fi

touch "$LIB/SWEEP_DONE"
echo "=== SWEEP COMPLETE: $(ls -d $LIB/*/ 2>/dev/null | wc -l) episodes ==="
