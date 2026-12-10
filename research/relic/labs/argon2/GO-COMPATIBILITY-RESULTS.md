# RELIC-L03 | Go Argon2id compatibility evidence
5 December 2026. Workflow: https://github.com/claytonralph/Eva-Galaxy-Vault/actions/runs/47522236460 . Job 145680922862, commit aa37606994d9cc9c6c63d2e0ae6e57589cecf4e0, completed successfully. Go 1.27.4 linux/amd64. Pinned module sums matched; go mod verify and go vet passed.

All three public synthetic vectors matched the local libargon2 and OpenSSL results: one top-level test and three subtests passed. Individual Go timings: 127.861485 ms (64 MiB), 304.749094 ms (128 MiB), 542.254186 ms (256 MiB). These are single-run wall-clock times, not calibrated device defaults.

Observed dependency closure for isolated test module:
```
golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=
golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=
golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=
golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=
```
Dependency retrieval works on authorised GitHub compute, not locally. No production go.mod or archive engine changes. No independent audit or licence clearance claimed. Task 06 moves from remote retrieval blocked to laboratory compatibility demonstrated; password envelope, resource policy, authenticated wrong-password rejection and cross-platform calibration remain open. No formal phase gate closed. Both FK-1 storage candidates remain under investigation. Two single-runner Linux workflows in this combined continuation, no new three-platform matrix.
