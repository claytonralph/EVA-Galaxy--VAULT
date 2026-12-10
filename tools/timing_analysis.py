#!/usr/bin/env python3
"""AC-7 laboratory timing analysis (ABSOLUTE III 06 §5 reporting elements).

Input: CSV "mode,level,class,nanoseconds" from TestTimingAC7.
For each mode and level: per-class distribution; for every pair of class-C
outcomes (and valid versus each class-C outcome, for context): Welch's t,
Cohen's d, median difference with a bootstrap 95% CI (500 resamples of a <= 20,000-observation subsample per class), the Kolmogorov-Smirnov
statistic, and the minimum detectable effect (MDE) at alpha = 1e-5 (|t| about
4.5, the dudect threshold) with 80% power. Outliers above the 99th percentile
are cropped per class (dudect practice); results with and without the crop are
reported. Container measurements are indicative only, NOT physical-platform
qualification.

Usage: python3 tools/timing_analysis.py RAW.csv OUT.md OUT.json
"""
import json
import sys
from collections import defaultdict
from itertools import combinations

import numpy as np
from scipy import stats

T_THRESHOLD = 4.5
Z_ALPHA, Z_POWER = 4.417, 0.842  # two-sided alpha = 1e-5 ; power 0.8
MODES = {1: "PERSONAL", 2: "QUANTUM", 3: "FORTRESS"}
CLASS_C = ["wrong", "unwrap_fail", "commit_fail", "malformed_enc"]


def load(path):
    data, header = defaultdict(list), []
    for line in open(path):
        if line.startswith("#"):
            header.append(line.strip("# \n"))
            continue
        m, level, cls, ns = line.strip().split(",")
        data[(int(m), level, cls)].append(int(ns))
    return {k: np.asarray(v, dtype=np.float64) for k, v in data.items()}, header


def crop(x, q=99):
    return x[x <= np.percentile(x, q)]


def compare(a, b, rng):
    t, _ = stats.ttest_ind(a, b, equal_var=False)
    sd = np.sqrt((a.var(ddof=1) + b.var(ddof=1)) / 2)
    d = (a.mean() - b.mean()) / sd if sd > 0 else 0.0
    med = np.median(a) - np.median(b)
    # bootstrap CI of the median difference on a bounded subsample (<= 20,000 per class, 500 resamples)
    sa = rng.choice(a, min(a.size, 20000), replace=False)
    sb = rng.choice(b, min(b.size, 20000), replace=False)
    boots = [np.median(rng.choice(sa, sa.size)) - np.median(rng.choice(sb, sb.size)) for _ in range(500)]
    lo, hi = np.percentile(boots, [2.5, 97.5])
    ks = stats.ks_2samp(a, b).statistic
    se = np.sqrt(a.var(ddof=1) / a.size + b.var(ddof=1) / b.size)
    mde_ns = (Z_ALPHA + Z_POWER) * se
    return {"welch_t": float(t), "cohen_d": float(d), "median_diff_ns": float(med), "median_diff_ci95_ns": [float(lo), float(hi)],
            "ks": float(ks), "mde_mean_ns": float(mde_ns), "detected": bool(abs(t) > T_THRESHOLD)}


def unit(ns):
    return f"{ns / 1e6:.3f} ms" if abs(ns) >= 1e5 else f"{ns / 1e3:.2f} µs"


def main(raw, out_md, out_json):
    data, header = load(raw)
    rng = np.random.default_rng(7)
    report, lines = {"environment": header, "results": []}, []
    lines += ["# AC-7 laboratory timing results (container, indicative only)", "",
              "Environment: " + "; ".join(header), "",
              f"Decision threshold |t| > {T_THRESHOLD} (dudect). MDE = smallest mean difference detectable at two-sided α = 1e-5 with 80% power. "
              "Cropped = per-class values above the 99th percentile removed.", ""]
    for (m, level) in sorted({(k[0], k[1]) for k in data}):
        classes = sorted([k[2] for k in data if k[0] == m and k[1] == level], key=lambda c: (c != "valid", c))
        lines += [f"## {MODES.get(m, m)} | {level}", "", "| class | n | median | mean | p99 |", "|---|---|---|---|---|"]
        for c in classes:
            x = data[(m, level, c)]
            lines.append(f"| {c} | {x.size} | {unit(np.median(x))} | {unit(x.mean())} | {unit(np.percentile(x, 99))} |")
        lines += ["", "| pair | Welch t (cropped) | Welch t (raw) | Cohen d | median Δ [95% CI] | KS | MDE (mean) | distinguishable? |", "|---|---|---|---|---|---|---|---|"]
        cc = [c for c in classes if c in CLASS_C]
        pairs = list(combinations(cc, 2)) + [("valid", c) for c in cc if "valid" in classes]
        for a, b in pairs:
            xa, xb = data[(m, level, a)], data[(m, level, b)]
            r = compare(crop(xa), crop(xb), rng)
            raw_t = float(stats.ttest_ind(xa, xb, equal_var=False)[0])
            kind = "class-C vs class-C" if a != "valid" else "valid vs class-C (context)"
            report["results"].append({"mode": MODES.get(m, m), "level": level, "pair": [a, b], "kind": kind, "raw_welch_t": raw_t, **r})
            lo, hi = r["median_diff_ci95_ns"]
            lines.append(f"| {a} vs {b} | {r['welch_t']:.2f} | {raw_t:.2f} | {r['cohen_d']:.3f} | {unit(r['median_diff_ns'])} [{unit(lo)}, {unit(hi)}] | "
                         f"{r['ks']:.3f} | {unit(r['mde_mean_ns'])} | {'YES' if r['detected'] else 'no'} |")
        lines.append("")
    if any(k[2] == "admission_refused" for k in data):
        x = data[(1, "full", "admission_refused")]
        lines += ["## Public (class-P) admission refusal", "", f"n = {x.size}; median {unit(np.median(x))}; p99 {unit(np.percentile(x, 99))}. "
                  "No KDF, KEM or AEAD runs before this refusal.", ""]
    open(out_md, "w").write("\n".join(lines))
    json.dump(report, open(out_json, "w"), indent=1)
    print("\n".join(lines))


if __name__ == "__main__":
    main(*sys.argv[1:4])
