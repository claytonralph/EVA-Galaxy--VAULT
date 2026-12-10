# Process-local laboratory resource admission

CONVERGENCE XIX, 6 December 2026.

The shared resource.Admission pool atomically reserves one active operation and its declared positive byte budget. It rejects requests beyond either capacity without waiting. Release is idempotent and safe under concurrent release calls. InspectLabQuantumAdmitted holds its reservation during ciphertext inspection and releases it on return. The CLI uses a shared pool of two inspections and twice the existing maximum laboratory container budget. These are provisional engineering defaults, not user-selected product limits.

This controls participating operations in a single process only. The byte metric counts declared inspection budgets, not actual allocated memory or disk space. Open file descriptors, other APIs, other processes, storage free space, plaintext staging residue, password KDF work and blocking OS reads are not covered. The original inspection API remains available for laboratory callers. A5 remains open. No credential processing or release approval.
