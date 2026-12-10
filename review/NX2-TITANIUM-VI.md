# TITANIUM VI | Prototype.15 laboratory checkpoint

8 December 2026. Base 441f6ba47db9dcf8d90c1cce2c20b7216ef2cfa9. Source 1008/1008 and applications 1048/1048 manifest entries verified. Git object integrity and supplied offline Go 1.27.4 module verification passed.

## Application workflow

The existing EGVARC01 / Core 4 public fixture browser now enables restoration directly from the verified selection. The GUI retains the selected folder, protection mode and exact SHA-256 from the authenticated content listing. Explicit destination selection and confirmation are required. The fixture-only Go harness compares the expected digest to the newly authenticated whole-archive digest before credential processing or staging restored files, then the existing stable ciphertext snapshot repeats the digest check. Wrong digest refuses restoration; an empty GUI-created parent may remain. Changing mode, commencing another fixture operation or rejecting a report clears the browser state. The independent demonstration tab still supports choosing another public fixture. No A1 or production archive format change.

Native child records are bounded to 65,536 characters; oversized records are discarded in entirety and force failure of an otherwise exit-zero operation. Queue capacity is 128 events, visible log is limited to the latest 512 Ki characters, with horizontal scrolling. The diagnostic log is not a complete archival transcript. A successful round trip requires exactly six ordered phase records and one completion marker as well as successful exit. Native desktop and qualification runner strip inherited VAULT_, EVA_ and NX2_ test-control environment keys; explicit fixture selectors and native test-child selectors remain available within their own workflows. These controls are not protection against a malicious substituted executable or compromised local host.

## Qualification

Baseline fresh untagged suite 1265 named passes, 16 skips, 16 test-bearing packages; separately replayed changed labarchive package (25 named passes, three skips, no failures). Tagged NX2 107 passes, five skips, zero failures. Go vet baseline and changed package passed. Five runner unit tests passed. Four changed TRINITY fixture test executables built (Linux native, three cross-builds); remaining 20 verified unchanged binaries retained. Native Linux desktop direct replay 19/19, including digest-bound restoration, wrong-digest refusal, incomplete/out-of-order round-trip evidence and bounded log. Prior 17-test replay and interrupted stress run retained; the latter stalled on a long wrapped Tk log line, addressed by non-wrapped log display and bounded multiline regression. Final packaged qualification evidence is stored alongside the source checkpoint. No independent vectors, new fuzz campaign, or native Windows/macOS test results claimed.

## Gates

A1, GUARDIAN VII, NX2 cryptography/format and all mandatory security gates unchanged. No operational credential route, no confidential data, no production approval. Portable Zstandard candidate acquisition remains blocked by DNS, D-1 remains open. Runtime provenance remains open. Windows/macOS native tests and standalone runtimes remain outstanding; M5 allocation, M6 integration, M7 recovery and M8 production qualification require applicable independent approvals. No remote writes or GitHub Actions dispatch. No 100 GB support claim.
