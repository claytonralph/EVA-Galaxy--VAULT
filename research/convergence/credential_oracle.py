"""Synthetic acceptance oracle; not an archive parser or credential verifier."""
from itertools import product

PASSWORD, MLKEM, X25519 = 1, 2, 4
REQUIRED = {"PERSONAL": PASSWORD, "QUANTUM": MLKEM | X25519,
            "FORTRESS": PASSWORD | MLKEM | X25519}


def admit(mode, routes):
    """Every complete restoration route must implement the declared mode."""
    required = REQUIRED.get(mode)
    return (required is not None and bool(routes) and
            all(type(route) is int and route == required for route in routes))


def verification_class(structure, signature, pinned, keyed):
    """Abstract evidence classification; booleans are synthetic inputs only."""
    if not structure or (pinned and not signature):
        return "rejected"
    if keyed:
        return "keyed-and-trusted" if pinned else "keyed"
    if pinned:
        return "trusted-signature"
    return "untrusted-signature" if signature else "structure-only"


def main():
    count = 0
    expected = {"PERSONAL": 1, "QUANTUM": 6, "FORTRESS": 7}
    for mode, valid in expected.items():
        for a in range(8):
            assert admit(mode, [a]) == (a == valid)
            count += 1
        for a, b in product(range(8), repeat=2):
            assert admit(mode, [a, b]) == (a == b == valid)
            count += 1
        assert not admit(mode, [])
        count += 1
    assert not admit("UNKNOWN", [7])
    assert not admit("FORTRESS", [True])
    count += 2
    print(f"Credential route model: {count} cases passed")
    cases = [
        ((False, False, False, False), "rejected"),
        ((True, False, False, False), "structure-only"),
        ((True, True, False, False), "untrusted-signature"),
        ((True, True, True, False), "trusted-signature"),
        ((True, False, False, True), "keyed"),
        ((True, True, False, True), "keyed"),
        ((True, True, True, True), "keyed-and-trusted"),
        ((True, False, True, True), "rejected"),
        ((False, True, True, True), "rejected"),
    ]
    for args, result in cases:
        assert verification_class(*args) == result
    print(f"Verification evidence model: {len(cases)} cases passed")
    print("No cryptographic runtime or production authorisation tested.")


if __name__ == "__main__":
    main()
