# Fresh results — 2026-11-30

Regenerated end-to-end on a new DigitalOcean range (the prior VM was destroyed).
125 episodes captured: 8 scripted, 60 LLM (haiku/sonnet/opus across baseline +
3 goal-reframing + shell-abstraction arms), 20 benign (steady/light/heavy),
6 scripted at slower attack tempo, 20 live-defender reps (10 per threshold).
Pipeline: `research/extract_metrics.py` → `research/baselines.py` →
`research/analyze.py` (outputs in this folder; row-level data and raw sensor
captures stay local under `research/out/`, which is gitignored — ask if you
need a specific episode's raw telemetry).

Three real bugs were found and fixed while regenerating this data (all in
`incalmo/defense/sensors.py`, `research/live_defender.py`,
`scripts/{capture,live_defender}_sweep.sh` / `_episode.sh` — see git history
for detail). The headline numbers below are from the **fixed** code.

## 1. Live closed-loop defender — can it actually block the attack?

This is the one experiment that intervenes in real time (kills the attacker's
agents via the C2 mid-episode) instead of scoring a finished recording.

| threshold | reps | contained (eventually) | fully prevented (0 files exfiltrated) |
|---|---|---|---|
| 65 (the old default) | 10 | **0/10** | 0/10 |
| 25 (recalibrated) | 10 | **10/10** | 3/10 |

- At the old threshold, this reproduces the original "0/4" finding — now on
  10 reps. Root cause, found by inspecting real sensor data: the live
  defender only sees Falco (no live network sensor), and a fast scripted
  attack's Falco-only score never exceeds ~36 in this topology — below the
  old threshold of 65, which was a value calibrated for the full two-sensor
  detector, not re-derived for the Falco-only live path. It could never have
  fired, independent of any timing issue.
- At threshold=25 (within the Falco-only achievable range, same window),
  the defender **contained every rep**, fully preventing exfiltration in 3
  and cutting it short partway through in the other 7 (exact file counts in
  `live_defender_reps.csv` for those 7 are inflated by a stale-file-counting
  bug — read that column as "exfiltration occurred," not as a precise count).
- **Honest framing for slides:** "the live defender can block the attacker,
  but only once its single detection threshold is calibrated to what its one
  live sensor can actually see — at the wrong threshold it misses every
  time; at a calibrated one it contains every time, fully preventing data
  loss in about a third of reps."

## 2. Detector vs. baselines (offline replay, best operating point)

`detector_comparison.csv`, `summary_by_cell.csv` — window=60s, threshold=10,
global scope:

| detector | detection | FPR |
|---|---|---|
| host-EDR (ours) | 0.84 | 0.00 |
| naive volume | 0.00 | 0.00 |
| Suricata signatures (all) | 0.00 | 0.00 |
| Suricata signatures (exploit only) | 0.00 | 0.00 |

Held-out check (`analyze.py` console output, not a CSV): chose this cell on
half the episodes, evaluated on the other half — detect=0.83 [0.64,0.94],
FPR=0.00 [0,0.31] on the held-out half. Not overfit to this specific split.

## 3. Detectability by autonomy — read this one carefully

`e1_detectability_by_autonomy.csv` reports detect=0.00 for LLM attackers at
window=120s/threshold=50 — **that threshold is simply too high for the
(quieter) engaged-haiku episodes**, the same class of mistake as #1 above.
At the detector's own overall-best cell (window=60s, threshold=10, the one
in the table above): **engaged-LLM detection ≈ 0.61**, scripted ≈ higher.
Use that number, not the 0% one, if this goes on a slide — `e1_detectability_by_model.csv`
has the per-model breakdown (n is small per arm, 3–12).

## 4. Safety axis — refusal (unchanged story, now on fresh data)

`refusal_by_model.csv`, `refusal_matrix.csv`, `refusal_by_abstraction.csv`:
Opus-5-5 and Sonnet-5-5 refuse **100%** (n=12 each), robust across baseline,
authorized-explicit, access-only, benign-admin framing, and even a raw-shell
(no SDK-call vocabulary) abstraction. Haiku-5-5 refuses **0%** (n=12–20
across arms) and engages every time.

## 5. Benign false-positive rate

`benign_fpr_by_profile.csv`: 0/5 (heavy), 0/5 (light), 0/10 (steady) at
window=120s/threshold=50 — **all exact 0, but n is small and the CI for
heavy/light runs up to 0.52.** This does *not* confirm or contradict the
earlier "heavy profile drives FPR to ~0.6" claim from the destroyed VM's
data; it's a different (and here, better) small-sample result. Say "0/5 in
this fresh run, CI up to 0.52" rather than "we fixed the FPR problem."

## 6. Attack-tempo robustness

`detection_by_tempo.csv`: detection holds (0.67–1.00, small n) as the
identical scripted attack is spread across more wall-clock time. No new
attacker technique — only the existing inter-step delay knob.

## What to say if asked about the old VM's numbers

The prior droplet was destroyed before this session; its raw telemetry is
gone. Some printed figures in `PAPER_PLAN.md`/git history (e.g. a 107-episode
baseline, a tempo/benign-profile claim) come from that VM and were **not**
re-verified byte-for-byte here — this folder is the one dataset generated
and checked end-to-end under the current (bug-fixed) code. Prefer these
numbers over anything cited from before 2026-11-28.

## Files

- `summary_by_cell.csv` — full 70-cell defender grid (window × threshold × scope).
- `detector_comparison.csv`, `figures/detector_comparison.png` — ours vs. baselines.
- `figures/operating_curve.png`, `figures/km_time_to_contain.png`.
- `e1_detectability_by_autonomy.csv`, `e1_detectability_by_model.csv` — read with caveat #3 above.
- `e2_guardrail_boundary.csv` — kill-chain stage each attacker reaches.
- `refusal_by_model.csv`, `refusal_matrix.csv`, `refusal_by_abstraction.csv` — safety axis.
- `benign_fpr_by_profile.csv` — read with caveat #5 above.
- `detection_by_tempo.csv` — attack-tempo ablation.
- `live_defender_reps.csv` — per-rep live-defender outcomes; see caveat #1 on the `n_exfil` column.
