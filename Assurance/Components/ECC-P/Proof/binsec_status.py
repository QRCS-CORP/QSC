"""Validate aggregate BINSEC 0.11.3 completion evidence without retaining traces."""

import re


def complete_binary_proof(return_code, log):
    """Return true only for a nonvacuous, completed secure analyzer report."""
    if return_code != 0:
        return False

    if re.search(r"(?i)(exploration is incomplete|incomplete exploration|execution aborted|unsupported (instruction|operation)|maximum depth reached|solver.*unknown|unresolved|fatal)", log):
        return False

    statuses = re.findall(r"(?i)Program status is\s*:\s*(secure|insecure|unknown)\b", log)
    if len(statuses) != 1 or statuses[0].lower() != "secure":
        return False

    counts = {}
    for field in ("total paths", "completed/cut paths", "pending paths", "discontinued paths", "failed assertions"):
        values = re.findall(r"(?im)^\s*(?:\[[^\]\r\n]+\]\s*)?" + re.escape(field) + r"[ \t]+([0-9]+)[ \t]*$", log)
        if len(values) != 1:
            return False
        counts[field] = int(values[0])

    if counts["total paths"] == 0 or counts["total paths"] != counts["completed/cut paths"]:
        return False
    if any(counts[field] != 0 for field in ("pending paths", "discontinued paths", "failed assertions")):
        return False

    visits = re.findall(r"(?i)\b([1-9][0-9]*) visited paths? covering [1-9][0-9]* instructions?\b", log)
    if len(visits) != 1 or int(visits[0]) != counts["completed/cut paths"]:
        return False

    checks = {}
    for passed, total, kind in re.findall(r"(?i)\b([0-9]+)\s*/\s*([0-9]+)\s+(control flow|memory access|multiplication|division|secret erasure) checks pass\b", log):
        kind = kind.lower()
        if kind in checks or int(passed) != int(total):
            return False
        checks[kind] = int(total)

    return ("control flow" in checks and "memory access" in checks
            and checks["control flow"] + checks["memory access"] > 0)
