# EVA-GALAXY VAULT | NEXUS II | MONOLITH: start here

7 December 2026. This continues MONOLITH II (base `0c68a9a526ef33a223e765532e46bb07709a5b4f`).

- Branch `nexus-ii-monolith`; the commits are in `NEXUS-II.bundle` and `NEXUS-II.patch`.
- Prototype.8 remains the latest desktop *release*. Its source carries one fix here (item 5); no new desktop binary is built.
- All production and independent review gates remain **OPEN**.

1. **Verify the package.** Run `sha256sum -c NEXUS-II-SHA256SUMS.txt`. Earlier manifests are retained as history.
2. **Read in this order:**
   1. `specification/NEXUS-II-MONOLITH-CONTENT.md`: the format;
   2. `review/NEXUS-II-SECURITY-ANALYSIS.md`: threat model, leakage, PO-NX-1 … 10;
   3. `review/NEXUS-II-RECOVERY-CREDENTIAL-STUDY.md`: FORTRESS recovery (R1);
   4. `review/NEXUS-II-ACCEPTANCE-MATRIX.md`;
   5. `specification/NEXUS-II-IMPLEMENTATION-ROADMAP.md`.
3. **Review the evidence.** Start at `evidence/NEXUS-II.md`. Logs, the 16 GiB measurements and the interoperability vectors are in `evidence/nexus-ii/`.
4. **Reproduce.** Follow `research/nexus2/README.md`, using Go 1.27.4 and the authenticated module cache. The independent check is `python3 -I tools/nx2_independent.py verify evidence/nexus-ii/vectors`.
5. **Prototype.8 fixes.** Both are in `internal/labarchive/desktop_fixture_test.go`, with the regression test `desktop_cancel_test.go`. To ship them, rebuild the desktop package with your release process.
   1. A cancelled inspect or reopen in the Vault demonstration tab was reported as "fixture identity or selected mode mismatch" or "authenticated declared mode or archive digest mismatch", that is, as tampering. It is now reported as "archive operation cancelled; nothing published".
   2. A reopen cancelled *after accounting began* (during snapshot or restore) retained its journal entry and lock. That demo folder then refused every later reopen with "accounting refused; inspect recovery state". Now a cancellation that is certain finishes accounting clean: nothing published, no residue reported, destination absent, and the work directory re-verified. Anything uncertain is still retained. Creation is unchanged. This refines the GUARDIAN "uncertain failures retain" policy and needs your review.
6. **Constraints respected:**
   - A1 is not redesigned. The credential package gained only an opt-in `ContentProfile` (format byte and chunk admission). Format 4 is byte-identical, and its interop passes 85/85.
   - No format is allocated: `EGVXNX02` and `0xE5` are laboratory placeholders.
   - No operational credential route uses NX2.
   - The FORTRESS recovery route is studied and tested but **not enabled**.
   - Q4 is addressed in implementation (literal HH in every chunk AAD) but **not closed**.
   - No real credentials or confidential files were used. All keys and passwords in vectors are public test fixtures.
