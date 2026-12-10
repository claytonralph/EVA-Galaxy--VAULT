# GUARDIAN VI | Exclusive transactional publication laboratory

7 December 2026. Parent c2eee1644178b2d1855478ad1e60df0f21306098. Synthetic content only; no operational credentials, no new format allocation, no changes to A1 or the existing archive formats.

## Contract

`DiskLab.PublishSynthetic` uses the existing GUARDIAN V staging, content validation and full readback before publishing. The destination is a single validated component in the same private parent. Directory handles are used for exclusive rename on Linux (`renameat2`, `RENAME_NOREPLACE`) and Darwin (`renameatx_np`, `RENAME_EXCL`). A native primitive error is not retried with a replace-capable rename. Windows and other platforms fail closed before reserving resources. Darwin is cross-compiled only.

The caller must supply a stable, exclusively controlled parent and journal, a local filesystem with reliable rename and sync semantics, and a single DiskLab coordinator. These conditions are not enforced against other processes. Network filesystems and hostile writers are outside this model. Native filename and filesystem qualification remains open.

1. Record a journal intent before staging.
2. Authenticate the entire logical stream, including its terminal record; verify private disk readback and inventory.
3. Sync child directories bottom-up, then the stage root and parent. File content was synced during staging. Check inventory and cancellation again before the native exclusive rename.
4. Exclusive rename is the publication commit point. If it succeeds, disarm scratch deletion, record the destination in the in-memory result, verify destination identity and sync the parent directory. No cancellation check after commit can turn a completed publication into a cancellation result.
5. Close handles and complete journal accounting. A successful result implies rename, directory sync, close and journal finish succeeded. Published files are never removed by scratch cleanup. Failure after rename preserves the output and retains accounting (or leaves the intent pending if the journal cannot finish). A clean pre-commit abort removes only tracked scratch entries; its cleanup is not independently directory-synced.

`Published` indicates native rename returned success, not crash durability; `DirectorySynced` indicates the post-rename sync returned success, not a physical power-loss guarantee. `Retained` means accounting requires investigation; the returned path is only a hint, not deletion authority. The summary is zero on any error. No automatic retry or clearing of pending journal records. The journal stores no path or durable stage-to-destination association; manual recovery and a reviewed persistent transaction protocol are still required. Journal file creation directory sync, cross-process exclusion, filesystem quotas, ACL checks, storage fault/real power loss testing and automatic reconciliation remain open. No secure erasure claim.

## Qualification

- `go test -short -count=1 -v -run '^TestPublish' ./research/monolith` tests success, existing file/empty/non-empty directory/dangling symlink, invalid destination, pre-commit tampering/trailing/cancel/injected sync and rename failure, post-commit cancellation/injected sync and journal failure, actual process death before/after rename and restart admission.
- `go test -count=1 -v -run '^TestPublishActualGiB$' ./research/monolith` publishes 1,074,716,672 generated logical bytes and rereads the final destination. Linux test runtime 13.53 s; /usr/bin/time peak RSS 104488 KiB. No real credentials or signed A1 archive.
- `go test -short -count=1 -tags c1lab -v -run '^TestPublish' ./research/monolith` includes compressed/padded data and incorrect size rejection. Linux cgo/libzstd only.
- Short regression: 1125 named pass events, 15 packages, 9 skips. Separate GiB test passed. Focused race, module verification, vet and Windows/macOS cross-compilation passed. No native Windows/macOS execution and no new desktop build.

## Open gates

MONOLITH review, Q4, key schedule, portable Zstandard, signed three-mode streaming integration, native Windows publication implementation and qualification, Darwin runtime, trusted directory/ACL policies, persistent ownership reconciliation, independent review and production acceptance all remain open. Prototype.8 remains the latest desktop application.
