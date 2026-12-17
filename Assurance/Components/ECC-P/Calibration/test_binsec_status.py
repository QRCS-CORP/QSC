"""Regression tests for aggregate BINSEC result classification."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "Proof"))
from binsec_status import complete_binary_proof

SINGLE = """             total paths                      1
             completed/cut paths              1
             pending paths                    0
             discontinued paths               0
             failed assertions                0
[checkct:result] Program status is : secure (0.023)
[checkct:info] 1 visited path covering 7 instructions
[checkct:info] 0 / 0 control flow checks pass
[checkct:info] 5 / 5 memory access checks pass
"""


def check(label, expected, code, report):
    """Check an aggregate report fixture and print a distinct disposition."""
    actual = complete_binary_proof(code, report)
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected}, received {actual}")
    print(f"PASS: {label}")


def main():
    """Run the standalone parser regression fixtures sequentially."""
    check("Single completed path", True, 0, SINGLE)
    check("Multiple completed paths", True, 0,
          SINGLE.replace("paths                      1", "paths                      2")
          .replace("paths              1", "paths              2")
          .replace("1 visited path covering", "2 visited paths covering"))
    check("Missing counters", False, 0, SINGLE.split("[checkct:result]")[1])
    check("Pending path", False, 0, SINGLE.replace("pending paths                    0", "pending paths                    1"))
    check("Discontinued path", False, 0, SINGLE.replace("discontinued paths               0", "discontinued paths               1"))
    check("Failed assertion", False, 0, SINGLE.replace("failed assertions                0", "failed assertions                1"))
    check("Incomplete exploration warning", False, 0, SINGLE + "Exploration is incomplete:\n")
    check("Check count mismatch", False, 0, SINGLE.replace("5 / 5", "4 / 5"))
    check("Vacuous check counts", False, 0, SINGLE.replace("5 / 5", "0 / 0"))
    check("Unknown analyzer result", False, 0, SINGLE.replace(": secure", ": unknown"))
    check("Nonzero analyzer exit code", False, 2, SINGLE)
    check("Unreconciled completed paths", False, 0, SINGLE.replace("paths                      1", "paths                      2"))
    check("Missing visited path evidence", False, 0, SINGLE.replace("1 visited path covering 7 instructions", ""))
    print("All aggregate report regression tests passed.")


if __name__ == "__main__":
    main()
