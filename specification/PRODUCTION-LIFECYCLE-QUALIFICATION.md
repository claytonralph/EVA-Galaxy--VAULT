# Production lifecycle qualification requirements

6 December 2026. Planning and review checklist, not a format change or gate closure. ABSOLUTE III remains authoritative; candidate A1 conditional, H-1 retained, H-2 deferred. No operational credential routes.

## Required engineering evidence

| Area | Acceptance evidence required | Status |
|---|---|---|
| Application ownership | One declared resource authority for read-only planning and inspection; native tests prove both commands reject exhausted allowance and resume after release. | Implemented, native qualification pending |
| Lifecycle ownership | One application-owned admission contract covering all active archive operations until cleanup completes. Reconcile retained staging residue separately from active work. | Open |
| Memory | Measured peak heap and resident memory across large-file workloads and concurrent operations; bound buffers and metadata independently of total payload size. | Open |
| Disk | Per-volume free-space checks, staged logical and allocated bytes, metadata overhead, quotas, final publication and retained residue; test changing free space and write errors. | Open |
| Interruption | Synthetic cancellation and process termination at operation boundaries, including after publication; identify incomplete staging conservatively without deleting unknown user files. | Open |
| Restore | Full authenticated restoration before final publication, exact logical bytes, no original replacement, honest cancellation and residue reports. | Open |
| Platform | Qualify actual Windows, Linux and macOS filesystem semantics, ownership and ACL assumptions, unsupported volumes and publication limitations. | Open |
| Scale | Agreed product workload targets, synthetic large-file and many-file measurements, compression policy and bounded decompression; no unreviewed format freeze. | Open |

The 64 MiB plaintext and 4096-entry bounds and applicable 128 MiB outer guard are laboratory caps, not product targets. Existing supplied-key tests do not establish candidate credential security. Current publication assumes a trusted stable private parent; no hostile-path sandbox, general portable atomic no-replace directory operation, crash durability or secure erasure claim. A reported residue path is not a deletion authorisation.

## Independent review handoff

Provide the pinned source commit, exact candidate specification, ABSOLUTE III report and amendment/proof registers, synthetic qualification logs and known limitations to an independent professional reviewer. Request written dispositions on Q1 commitment, Q2 FORTRESS (including the recipient-key-known case) and Q6 failure contract and all remaining obligations. Track AM-1 through AM-10, PO-1 through PO-7, AC-1 through AC-17 and RELIC VIII A1 through A9. No status is closed by this checklist. Complete original Qwen ABSOLUTE II text remains missing; do not infer its contents. Keep credentials disabled until reviewed acceptance.
