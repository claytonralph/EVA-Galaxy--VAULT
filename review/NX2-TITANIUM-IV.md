# TITANIUM IV | Prototype.13 laboratory checkpoint

8 December 2026. Base 3efe66aa8d3ed17d941546de6e15483b04ec2ac3. Synthetic public fixtures only; no format allocation, operational route, or independent approval. A1, GUARDIAN VII and dependency pins unchanged.

## M3/M4 extraction and native qualification

- Authenticated catalogue admission now checks the destination and directory-sync support before creating a journal record or stage. Exclusive rename remains the commit point. An attempted but failed stage factory is tracked independently of the optional laboratory journal; possible residue is reported, not deleted. Fault injection covers both with/without journal, unsupported sync and partial-stage failure. These changes do not resolve hostile local namespace races, Windows directory durability, or VJ02 recovery integration.
- Native qualification runner selects explicit test names, checks named outcomes and required coverage, distinguishes missing/failing/skipped tests, captures raw logs, binary SHA-256, OS and architecture. Exit 0 means the selected short synthetic checks passed, 1 means failure or missing coverage, 2 means incomplete with skips. It is not a security attestation. Windows GUARDIAN publication remains disabled; NX2 publication is not approved on Windows. The runner requires Python 3.11+ with Tk on Windows/macOS. Linux GUI qualification uses the inherited bundled candidate runtime.
- Native Linux packaged runner: 53 named GUARDIAN pass events, 58 named NX2 pass events, 15/15 GUI tests, zero skips or missing tests in the selected runner groups. Two parser unit tests passed (including negative cases). Windows and both macOS NX2 test executables cross-compiled; no native execution. Four test binaries rebuilt; 20 unchanged application backends reused from verified Prototype.12.

## M2 codec and vector replay

- Fresh full untagged Go suite: 1,255 named passes, 16 skips, 16 test-bearing packages, zero failures. Tagged NX2 suite: 97 passes, five skips, zero failures. Go vet and offline module verification passed.
- New opt-in Go archive corpus replay reads exact historical and regenerated public vectors, checks expected outcome classes and listing digests. Both 44-case corpora passed. Fresh generator wrote 44 vectors; both sets retain laboratory placeholders. Go replay is not independent implementation verification. Python replay failed at import (installed cryptography 46.0.4 lacks mldsa); preserve that log, no Python approval claimed.
- Two five-second fuzz smoke runs completed: frame scanner 66,537 executions, decoder 39,420 executions. The tagged codec remains system libzstd, not portable or production-authenticated. DNS resolution of proxy.golang.org failed. No unauthenticated dependency added. Existing PowerShell acquisition helper remains a candidate-only route on an authorised connected workstation; D-1 remains open.

## Release gates

M1 and M2 dependency selection/authentication remain open; M3/M4 native Windows/APFS qualification, directory durability and hostile-writer limitations remain open. M5 allocation and M8 qualification require independent approval, M6 integration remains gated by M5, M7 operational recovery credentials disabled. Windows/macOS standalone runtime not supplied, Linux runtime provenance remains open. No new 100 GB claim. No remote writes or GitHub Actions dispatch. Application label Prototype.13; unchanged backend version label inherited. Preserve all original and earlier failure evidence.
