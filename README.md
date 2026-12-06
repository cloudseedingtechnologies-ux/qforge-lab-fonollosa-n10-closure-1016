# qforge-lab-fonollosa-n10-closure-1016

Finite lab closure for Fonollosa `N_min(10)` from the qforge-lab Campaign 34 AJ2.1 band.

## Status labels (read carefully)

- **Claim ceiling:** `CONDITIONAL_EXACT_SETTLEMENT_N_min_10_eq_1016`
- **Settled value under those conditions:** `N_min(10) = 1016`
- **Guardrails:** `QPU = false` | `clay_proof = 0` | no RSA/AES compromise claims
- **Hardware aliases:** results produced on `node-b` (audit/replay) / lab cluster `qforge-lab`; pushes from `node-a`

### Exact conditions of the conditional settlement

1. Contiguous EMPTY moduli `N ∈ [961..1015]` (`55/55`) under the sealed `fon10_sm86_closure_v2` GPU engine + prefix generator checkpoint binding in `receipts/ANTIGRAVITY_AJ2_1_CERTIFIED.json`.
2. Cumulative gap-free EMPTY chain `N ∈ [569..1015]` (`447` moduli) assembled from prior sealed bands (see `chain/CHAIN_569_1015_MANIFEST.json`).
3. Independent `sitjar_fon` spot replays at `N=971` and `N=997` both report `found=0` (logs under `sitjar/`).
4. Part A control suite (5/5) and zero overflow flags as recorded in the certified JSON.
5. This is a **finite-experiment / conditional exact settlement**, not a Clay/Millennium proof (`clay_proof = 0`).

## Contents

- `fon10_per_modulus_961_1015.jsonl` — per-modulus AJ2.1 receipts
- `receipts/` — certified + receipt JSON
- `verifier/verify_aj2_1.py` — independent verifier
- `chain/` — band jsonls + manifest covering `569..1015`
- `sitjar/` — `N=971` / `N=997` spot-replay logs

## Non-claims

- Does **not** claim an unconditional analytic proof of `N_min(10)`.
- Does **not** claim RSA/AES cryptanalysis or any cipher break.
- Does **not** claim QPU execution (`QPU = false`).
