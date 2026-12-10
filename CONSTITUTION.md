# VAULT constitution
- Purpose: user-controlled offline encrypted archives, not networking or background file encryption. Only explicit user-selected input; never delete or overwrite source files. No telemetry, accounts, subscriptions or mandatory server.
- Security first, UI second. Use maintained standard cryptographic libraries. Never ship experimental crypto or advertise absolute security.
- Mandatory before v1.0: PERSONAL, QUANTUM, FORTRESS. FORTRESS requires both factors; no hidden password-only or key-only recovery envelope. No silent downgrade.
- Default encrypt filenames and sensitive metadata. Public format headers may expose version, size and necessary routing information; document leakage.
- Verify archive integrity and completeness before committing restored output; safe staging and cleanup. Reject unsupported modes and versions. Bounded resources and explicit overwrite consent; default no overwrite.
- Windows, Linux, macOS desktop before stable release; Android next. Offline operation across all core features.
- Keep RELIC research separate from stable suites. No automatic inheritance of live FK-1 security properties.
- New VAULT source Apache-2.0. Preserve third-party licences. Existing research licences remain separate.
- Never modify claytonralph/Eva-Galaxy. Owner pushes manually. Only authorised VAULT development commits, with coherent test evidence.
- Mark a task closed only when its required evidence exists; record blockers and actual outcomes. Independent review before production.
- Owner decision, 5 December 2026: claytonralph/Eva-Galaxy-Vault (private, main) is the authoritative VAULT development, research and compute repository. Prefer local testing; native CI for consolidated checkpoints. No writes to FK-1 repositories.

## Owner direction | RELIC | handover v1.2

RELIC is a mandatory research and development objective, not an optional extension. The intended product is EVA-GALAXY VAULT, powered by Flying Key (FK-1 RELIC), subject to demonstration. Preserve the conventional 46-task engineering roadmap and use established primitives and reference systems. Continue GENESIS, AEGIS and NEXUS independently of research.

RELIC must remain isolated from production until its storage-specific specification, security claims, comparison against existing constructions, reference tests and independent review are accepted. No unreviewed suite may ship; no automatic inheritance of CONNECT forward secrecy or post-compromise security. If the research does not support a proposed property, revise or abandon the property; never weaken acceptance criteria. Production format freeze and RELIC-branded release require the additional research gate. If RELIC cannot pass, seek an explicit owner decision before any conventional-only release or branding change.

No changes to FK-1 repositories. Existing licensing, explicit user authorisation, no source modification/deletion and all three protection modes remain mandatory.
