#!/usr/bin/env python3
"""Finite-domain checks of abstract contracts, not production-C proofs."""

import itertools
import json


def capacity_contract():
    """Exhaustively check a reference capacity relation over a small domain."""
    cases = 0
    for capacity in range(33):
        for used in range(capacity + 1):
            for requested in range(33):
                accepted = requested <= capacity - used
                if accepted != (used + requested <= capacity):
                    raise AssertionError("capacity model equivalence")
                cases += 1
    return cases


def cleanup_contract():
    """Enumerate abstract lifecycle sequences and check their invariants."""
    actions = ("populate", "clear", "discard")
    cases = 0
    for sequence in itertools.product(actions, repeat=6):
        owned = False
        storage_nonzero = False
        for action in sequence:
            prior = (owned, storage_nonzero)
            if action == "populate" and not owned:
                owned, storage_nonzero = True, True
            elif action == "clear":
                owned, storage_nonzero = False, False
            elif action == "discard" and not owned:
                owned, storage_nonzero = False, False
            else:
                # Disallow replacing or discarding a populated object.
                if (owned, storage_nonzero) != prior:
                    raise AssertionError("rejection changes model state")
            if storage_nonzero and not owned:
                raise AssertionError("unowned secret storage in abstract model")
            if action == "clear" and (owned or storage_nonzero):
                raise AssertionError("abstract cleanup postcondition")
            cases += 1
    return cases


def main():
    result = {
        "campaign": "QSA-11A/QSA-11B",
        "discipline": "abstract finite-domain contract model",
        "implementation_binding": False,
        "results": [
            {"test_id": "QSA-11A-MODEL-001", "cases": capacity_contract(), "status": "pass"},
            {"test_id": "QSA-11B-MODEL-001", "cases": cleanup_contract(), "status": "pass"},
        ],
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
