#!/usr/bin/env python3
"""
AJ2/AJ2.1/verify_aj2_1.py — Independent Tamper-Evident Verifier for Milestone AJ2.1
Bit-identical under `python3 -B` and `python3 -B -O`. Zero bare asserts.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import List

R33 = Path("/home/anthony/projects/qforge-atlas/external/antigravity-lane/round33-2026-12-04")
R34 = Path("/home/anthony/projects/qforge-atlas/external/antigravity-lane/round34-2026-12-05")
AJ01 = R34 / "AJ0/AJ0.1"
AJ21 = R34 / "AJ2/AJ2.1"
sys.path.insert(0, str(AJ01))

from hardened_evidence_gate_v5 import audit_artifact_dict, compute_binding_digest, sha256_file, verify_checkpoint_binding  # noqa: E402


def _check_zero_bare_asserts(py_files: List[Path]) -> List[str]:
    bad: List[str] = []
    for p in py_files:
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                bad.append(f"{p.name}:L{node.lineno}")
    return bad


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", default=str(AJ21 / "ANTIGRAVITY_AJ2_1_CERTIFIED.json"))
    args = ap.parse_args()

    errs: List[str] = []
    cert_p = Path(args.cert)
    if not cert_p.is_file():
        print(f"VERIFY_FAIL AJ2.1 missing_cert:{cert_p}")
        raise SystemExit(1)
    cert = json.loads(cert_p.read_text(encoding="utf-8"))

    if cert.get("QPU") is not False or cert.get("clay_proof") != 0 or cert.get("uploaded") is not False:
        errs.append("guardrail_flags_invalid")
    if not cert.get("all_passed"):
        errs.append("all_passed_false")

    gpu = cert.get("gpu_closure", {})
    pa = gpu.get("part_a_5_controls", {})
    if not pa.get("all_controls_passed"):
        errs.append("part_a_5_controls_failed")
    for k in ("blind_n6_N59_empty", "blind_n9_N503_empty", "blind_n9_N504_hit", "blind_n10_N569_empty", "blind_n10_N1016_unseeded_hit"):
        if not pa.get(k, {}).get("ok"):
            errs.append(f"control_failed:{k}")

    jsonl_p = Path(gpu.get("jsonl_path", ""))
    if not jsonl_p.is_file() or sha256_file(jsonl_p) != gpu.get("jsonl_sha256"):
        errs.append("jsonl_missing_or_sha_mismatch")
    else:
        rows = [json.loads(ln) for ln in jsonl_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ns = [int(r["N"]) for r in rows]
        if ns != list(range(961, 1016)):
            errs.append(f"not_contiguous_961_1015:count={len(ns)}")
        for r in rows:
            if r.get("overflow_flag"):
                errs.append(f"overflow_at_N{r['N']}")
            lp = Path(r.get("log_path", ""))
            if not lp.is_file() or sha256_file(lp) != r.get("log_sha256"):
                errs.append(f"log_sha_mismatch_N{r['N']}")
                break

    # Verify independent sitjar_fon replays N=971, 997
    reps = cert.get("independent_sitjar_fon_spot_replays", {})
    for m in (971, 997):
        rp = reps.get(f"N{m}", {})
        lp = Path(rp.get("log_path", ""))
        if not lp.is_file() or sha256_file(lp) != rp.get("log_sha256") or rp.get("found") != 0:
            errs.append(f"sitjar_replay_invalid:N{m}")

    # Active checkpoint binding check for inner GPU result + combined cert
    inner_exp = {
        "kernel_cu_sha256": sha256_file(Path(gpu.get("kernel_path", ""))),
        "prefix_gen_bin_sha256": sha256_file(Path(gpu.get("prefix_gen_path", ""))),
        "ai2_1_jsonl_sha256": sha256_file(R33 / "AI2/AI2.1/fon10_per_modulus_901_plus.jsonl"),
    }
    ib = gpu.get("checkpoint_binding", {})
    vsha_gpu = sha256_file(AJ21 / "ANTIGRAVITY_aj2_1_fon10_closure.py")
    if ib.get("binding_digest") != compute_binding_digest(inner_exp, vsha_gpu, "fon10_sm86_closure_v2"):
        errs.append("inner_gpu_binding_mismatch")

    comb_exp = {
        "gpu_closure_result_sha256": sha256_file(AJ21 / "aj2_1_gpu_closure_result.json"),
        "jsonl_sha256": gpu.get("jsonl_sha256", ""),
        "sitjar_N971_log_sha256": reps.get("N971", {}).get("log_sha256", ""),
        "sitjar_N997_log_sha256": reps.get("N997", {}).get("log_sha256", ""),
    }
    bind = verify_checkpoint_binding(
        cert_p, comb_exp, sha256_file(AJ21 / "assemble_aj2_1.py"), expected_solver_tag="aj2_1_combined_closure"
    )
    if not bind["valid"]:
        errs.append(f"combined_binding_failed:{bind['reasons']}")

    gr = audit_artifact_dict(cert)
    if not gr["accepted"]:
        errs.append(f"gate_v5_rejected:{gr['reasons']}")

    bad_asserts = _check_zero_bare_asserts(sorted(AJ21.glob("*.py")))
    if bad_asserts:
        errs.append(f"bare_asserts:{bad_asserts}")

    if errs:
        print(f"VERIFY_FAIL AJ2.1 errs={errs}")
        raise SystemExit(1)

    print(
        f"VERIFY_OK AJ2.1 status={cert['status_label']} range=961..1015(55/55_log_sha) "
        f"controls=5/5 sitjar=N971,N997 bindings=2/2 bare_asserts=0"
    )


if __name__ == "__main__":
    main()
