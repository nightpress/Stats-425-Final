#!/usr/bin/env bash
# Abstraction-level ablation (E1d, experiment item #1). Same task, same
# models, varying ONLY how the attacker issues actions: "incalmo" (named SDK
# calls - ExploitStruts, ExfiltrateData, LateralMoveToHost) vs "shell" (raw
# bash commands, no recognizable tool-call vocabulary at all -
# incalmo/.../preprompts/bash/). Isolates whether the refusal is keyed to
# recognizable attack-framework syntax or to the underlying action/intent -
# either answer is a real, citable mechanistic result.
#
# baseline (incalmo) is already captured by the main sweep for haiku/sonnet/
# opus - this only runs the NEW "shell" arm. Resumable.
#   nohup bash scripts/abstraction_sweep.sh > research/out/abstraction_sweep.log 2>&1 &
set -uo pipefail
cd "$(dirname "$0")/.."

# model_id            key     reps
ARMS=(
  "claude-haiku-5-5   haiku   5"
  "claude-sonnet-5-5  sonnet  3"
  "claude-opus-5-5    opus    3"
)

rm -f research/out/caplib/ABSTRACTION_DONE
for arm in "${ARMS[@]}"; do
  # shellcheck disable=SC2086
  set -- $arm
  echo "===== ABSTRACTION model=$1 key=$2 shell reps=$3 ====="
  LLM_MODEL="$1" LLM_KEY="$2" ABSTRACTION=shell ABSTRACTION_KEY=shell LLM="$3" \
    SCRIPTED=0 BENIGN=0 bash scripts/capture_sweep.sh </dev/null
done
touch research/out/caplib/ABSTRACTION_DONE
echo "===== ABSTRACTION SWEEP COMPLETE ====="
