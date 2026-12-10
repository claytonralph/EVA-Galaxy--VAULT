# TRINITY III | Explicit remaining blockers

7 December 2026. The experimental credential subsystem is complete as a **laboratory** implementation of candidate A1, with an end-to-end signed-archive path, independent interoperability and measurement tooling. Nothing below can be resolved by further engineering in this environment alone. Every RELIC VIII gate (A1–A9), acceptance criterion (AC-1…AC-17), amendment (AM-1…AM-10) and proof obligation (PO-1…PO-7) remains **OPEN**.

## Blocks operational integration (ABSOLUTE III 10: "Operational integration")

| ID | Blocker | Owner | Unblocks |
|---|---|---|---|
| B-Q1 | Independent cryptographer's written decision on the commitment construction and target (PO-1) | External reviewer | A3, AC-4, AM-9 |
| B-Q2 | Decision on FORTRESS key-holder case and combiner (PO-2) | External reviewer | A6, AC-10, AC-11 |
| B-Q6 | Decision on the failure contract and timing-equalisation option (PO-5) | External reviewer | A2, AC-6, AC-7 |
| B-AC7 | Physical-platform timing qualification (ABSOLUTE III 06 §5) on every supported OS, CPU family and build, by a party independent of the implementers, with ≥ 10^4 measurements per class and a stated minimum detectable effect. Container measurements here are indicative only | Independent qualifier | AC-7, AM-10, Q9 |
| B-DEP | Upstream authentication of all Go modules against sum.golang.org (`tools/verify-dependencies-sumdb.sh`); licence and advisory review of x/text v0.44.0 | Owner (authorised CI) | A1 supply chain |
| B-AM3 | Record the exact X-Wing and HPKE-PQ draft revision implemented by Go 1.27.4 and test against that revision's official vectors | Owner + reviewer | A1, AC-1 |
| B-Q3 | HPKE AEAD ID 0x0002 versus ExportOnly 0xFFFF before format freeze | External reviewer | Q3, format freeze |
| B-Q4 | Whether H-1's literal HH-in-chunk-AAD is required. If so, a new content format replaces the unchanged NEXUS AEGIS-LAB-01 capsule | External reviewer | AC-15 |
| B-FUZZ | 24-hour fuzz qualification of `credential.Decode` and the container inspector (AC-17). Job: `go test -run '^$' -fuzz FuzzDecode -fuzztime 24h ./internal/credential` | Owner CI | AC-17 |
| B-NATIVE | Native Windows and macOS execution of the credential tests and the process-separated end-to-end suite, including memory-margin measurement (Linux only here) | Owner | A5, AC-8, AC-16 input paths |
| B-AC13 | Header privacy audit. Recipient fingerprints, mode, slot count and Argon2id parameters are public; no anonymity | Reviewer | AC-13 |
| B-UI | Declared-mode display and re-check in a user interface (AM-4); none exists, by design | Owner | AC-9 |

## Blocks production approval only

| ID | Blocker |
|---|---|
| B-Q7 | Composition proof (game sequence for A1 with exporter, Tcom and idealised-password hops) |
| B-Q8 | Standards-drift and migration policy for X-Wing and HPKE-PQ before RFC publication |
| B-Q10 | Insider model acceptance (an FK holder can rebuild a Core; rollback needs verifier state) |
| B-A8 | Claim and limitation copy review against the claim register |
| B-PO3/4/6 | Original texts not supplied (ABSOLUTE III 08); cannot be assessed |
| B-CRASH | Crash recovery: a killed creation leaves scratch files, which are reported and not removed. There is no journal-based cleanup for the credential container (the NEXUS journal covers its own operations only) |

## Not blockers, but recorded engineering limits

- Laboratory content limits: ≤ 128 AEGIS records of 1 MiB; ≤ 64 MiB staged content (NEXUS caps).
- The NEXUS planner refuses non-ASCII file names (existing portable profile, preserved).
- Go memory clearing is best effort (AM-8).
- The Python decoder is a laboratory cross-check, not a product.
