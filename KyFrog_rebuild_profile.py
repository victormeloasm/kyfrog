#!/usr/bin/env python3
"""
kyfrog_rebuild_profile.py

Standalone script that reconstructs the full KyFrog-1024-1103-Paranoid
parameter profile *and* recomputes all derived values from the core
constants, with sanity checks.

It does NOT read any external files. Everything is embedded and derived
inside this script so the configuration is fully reproducible.

Usage:
    python3 kyfrog_rebuild_profile.py
    python3 kyfrog_rebuild_profile.py --out some_other_profile.json
"""

import argparse
import json
import math
from pathlib import Path


def build_paranoid_profile() -> dict:
    # ---- Core parameters (from the paranoid report) ----
    n = 1024
    k = 1
    q = 1103
    sigma_s = 1.4
    sigma_e = 1.4
    classical_bits = 325.3
    quantum_bits = 325.3

    # ---- Derived quantities (computed, not just hard-coded) ----

    # bits_per_coeff = ceil(log2(q))
    bits_per_coeff = math.ceil(math.log2(q))

    # poly_bits_packed = n * bits_per_coeff
    poly_bits_packed = n * bits_per_coeff

    # poly_bytes_packed = poly_bits_packed / 8
    poly_bytes_packed = poly_bits_packed // 8

    # representation as uint16 array
    poly_bytes_u16 = n * 2

    # alpha = sigma / q (for reference)
    alpha_s = sigma_s / q
    alpha_e = sigma_e / q

    # Sanity checks against known values from the paranoid report
    expected_bits_per_coeff = 11
    expected_poly_bytes_packed = 1408
    expected_poly_bytes_u16 = 2048

    if bits_per_coeff != expected_bits_per_coeff:
        raise ValueError(
            f"bits_per_coeff mismatch: got {bits_per_coeff}, "
            f"expected {expected_bits_per_coeff}"
        )

    if poly_bytes_packed != expected_poly_bytes_packed:
        raise ValueError(
            f"poly_bytes_packed mismatch: got {poly_bytes_packed}, "
            f"expected {expected_poly_bytes_packed}"
        )

    if poly_bytes_u16 != expected_poly_bytes_u16:
        raise ValueError(
            f"poly_bytes_u16 mismatch: got {poly_bytes_u16}, "
            f"expected {expected_poly_bytes_u16}"
        )

    profile = {
        "name": "KyFrog-1024-1103-Paranoid",
        "tag": "KyFrog_n1024_q1103_k1_id16",
        "id": 16,
        "n": n,
        "k": k,
        "q": q,
        "sigma_s": sigma_s,
        "sigma_e": sigma_e,
        "classical_bits": classical_bits,
        "quantum_bits": quantum_bits,
        "fail_prob": 0.0,
        "best_attack": "dual_hybrid",
        "derived": {
            "bits_per_coeff": bits_per_coeff,
            "poly_bits_packed": poly_bits_packed,
            "poly_bytes_packed": poly_bytes_packed,
            "poly_bytes_u16": poly_bytes_u16,
            "alpha_s": alpha_s,
            "alpha_e": alpha_e,
        },
    }
    return profile


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Recreate the KyFrog-1024-1103-Paranoid profile JSON and "
            "recompute all derived parameters from embedded constants."
        )
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("kyfrog_paranoid_profile.json"),
        help="Output JSON profile path (default: kyfrog_paranoid_profile.json)",
    )
    args = parser.parse_args(argv)

    profile = build_paranoid_profile()

    # Print a small summary on stdout so it's clear the script is actually
    # computing things.
    print("[KyFrog] Core parameters:")
    print(f"  n = {profile['n']}")
    print(f"  k = {profile['k']}")
    print(f"  q = {profile['q']}")
    print(f"  sigma_s = {profile['sigma_s']}")
    print(f"  sigma_e = {profile['sigma_e']}")
    print("[KyFrog] Derived parameters:")
    d = profile["derived"]
    print(f"  bits_per_coeff    = {d['bits_per_coeff']}")
    print(f"  poly_bits_packed  = {d['poly_bits_packed']}")
    print(f"  poly_bytes_packed = {d['poly_bytes_packed']}")
    print(f"  poly_bytes_u16    = {d['poly_bytes_u16']}")
    print(f"  alpha_s           = {d['alpha_s']:.12f}")
    print(f"  alpha_e           = {d['alpha_e']:.12f}")

    args.out.write_text(json.dumps(profile, indent=2), encoding="utf-8")
    print(f"[KyFrog] Paranoid profile written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
