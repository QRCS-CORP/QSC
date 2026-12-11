"""QSA-03B selective CBMC retry with auditable bounds and resource diagnostics."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[4]
SRC = ROOT / "Source/QSC"
STOP = None


def stop_handler(signum, frame):
    global STOP
    STOP = signum


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_text(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def integer(path):
    value = read_text(path).strip()
    return int(value) if value.isdigit() else None


def cgroup_path():
    for line in read_text(Path("/proc/self/cgroup")).splitlines():
        if line.startswith("0::"):
            path = Path("/sys/fs/cgroup") / line[3:].lstrip("/")
            if path.is_dir():
                return path
    return Path("/sys/fs/cgroup")


def memory_snapshot(pid=None):
    result = {}
    mem = read_text(Path("/proc/meminfo"))
    for key in ("MemTotal", "MemAvailable", "SwapFree"):
        match = re.search(r"^" + key + r":\s+(\d+)\s+kB", mem, re.M)
        if match:
            result[key + "_bytes"] = int(match.group(1)) * 1024
    cg = cgroup_path()
    result["cgroup"] = str(cg)
    result["cgroup_limits"] = []
    for group in [cg, *cg.parents]:
        if group == Path("/sys/fs"):
            break
        maximum = integer(group / "memory.max")
        current = integer(group / "memory.current")
        if maximum is not None and current is not None:
            result["cgroup_limits"].append({"path": str(group), "max": maximum, "current": current})
    result["cgroup_events"] = read_text(cg / "memory.events").strip()
    if pid is not None:
        status = read_text(Path(f"/proc/{pid}/status"))
        for key in ("VmRSS", "VmHWM", "VmSize"):
            match = re.search(r"^" + key + r":\s+(\d+)\s+kB", status, re.M)
            if match:
                result[key + "_bytes"] = int(match.group(1)) * 1024
        stat = read_text(Path(f"/proc/{pid}/stat"))
        if ")" in stat:
            fields = stat.rsplit(")", 1)[1].split()
            if len(fields) > 12:
                result["cpu_seconds"] = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    return result


def memory_budget(snapshot):
    candidates = []
    if snapshot.get("MemAvailable_bytes") is not None:
        candidates.append(snapshot["MemAvailable_bytes"])
    for group in snapshot["cgroup_limits"]:
        candidates.append(max(0, group["max"] - group["current"]))
    # Reserve 25% of initial available memory and at least 512 MiB for runner overhead.
    if not candidates:
        return None
    available = min(candidates)
    return max(0, min(available * 3 // 4, available - 512 * 1024 * 1024))


def terminate(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    profile, target = sys.argv[3:5]
    if profile not in ("default", "extended") or target not in spec["targets"]:
        raise ValueError("Invalid public qualification selection")
    spec["defines"] = ["QSC_RCS_EXTENDED_ROUND_COUNTS"] if profile == "extended" else []
    spec["tests"] = spec["tests"][:2] + [spec["targets"][target]["test"]]
    spec["required_properties"] = spec["targets"][target]["required_properties"]
    spec["inventory_entry"] = spec["tests"][-1][1]
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    harness = ROOT / spec["harness"]
    record = {"schema_version": "1.0", "component": spec["component"],
              "campaign": spec["campaign"], "source_commit": spec["source_commit"],
              "assurance_commit": os.getenv("GITHUB_SHA"), "workflow_run_id": os.getenv("GITHUB_RUN_ID"),
              "workflow_run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
              "timestamp": datetime.now(timezone.utc).isoformat(), "environment": platform.platform(),
              "tool_version": spec["tool_version"], "status": "blocked",
              "scope": spec["targets"][target]["scope"], "round_profile": profile, "target": target,
              "bound_rationale": spec["bound_rationale"], "commands": [], "tests": []}
    env = os.environ.copy()
    env.update(LC_ALL="C", TERM="dumb", NO_COLOR="1")

    def checkpoint():
        tmp = out / "results.json.tmp"
        tmp.write_text(json.dumps(record, indent=2) + "\n")
        tmp.replace(out / "results.json")

    def execute(argv, name, timeout=600, monitored=False):
        if STOP is not None:
            raise RuntimeError(f"Interrupted by signal {STOP}")
        log, err = out / (name + ".log"), out / (name + ".stderr")
        telemetry = out / (name + ".resources.jsonl")
        item = {"argv": argv, "log": log.name, "stderr": err.name, "exit_code": None,
                "status": "running"}
        record["commands"].append(item)
        checkpoint()
        initial = memory_snapshot()
        budget = memory_budget(initial) if monitored else None
        item["initial_memory"] = initial
        item["rss_budget_bytes"] = budget
        item["telemetry"] = telemetry.name
        if monitored and budget is not None and budget < 256 * 1024 * 1024:
            item["status"] = "insufficient_runner_memory"
            checkpoint()
            return item, log, err
        print(f"[START] {name}; timeout {timeout}s; RSS budget {budget}", flush=True)
        started = time.monotonic()
        peak = 0
        next_progress = 0
        with log.open("wb") as f, err.open("wb") as e, telemetry.open("w") as trace:
            with subprocess.Popen(argv, cwd=out, stdout=f, stderr=e, env=env, start_new_session=True) as proc:
                while True:
                    elapsed = time.monotonic() - started
                    snapshot = memory_snapshot(proc.pid)
                    rss = snapshot.get("VmRSS_bytes", 0)
                    peak = max(peak, rss, snapshot.get("VmHWM_bytes", 0))
                    trace.write(json.dumps({"elapsed_seconds": round(elapsed, 3), **snapshot}) + "\n")
                    trace.flush()
                    if elapsed >= next_progress:
                        print(f"[RUNNING] {name}; elapsed {elapsed:.1f}s; RSS {rss // (1024 * 1024)} MiB; "
                              f"peak {peak // (1024 * 1024)} MiB; CPU {snapshot.get('cpu_seconds', '?')}s; "
                              f"stdout {log.stat().st_size} bytes; stderr {err.stat().st_size} bytes", flush=True)
                        next_progress = elapsed + 15
                    if proc.poll() is not None:
                        item["status"] = "exited"
                        break
                    if STOP is not None:
                        item["status"] = "interrupted"
                        item["signal"] = STOP
                        terminate(proc)
                        break
                    if elapsed >= timeout:
                        item["status"] = "timeout"
                        terminate(proc)
                        break
                    low_headroom = any(g["max"] - g["current"] < 256 * 1024 * 1024
                                       for g in snapshot["cgroup_limits"])
                    low_headroom = low_headroom or snapshot.get("MemAvailable_bytes", 2**63) < 256 * 1024 * 1024
                    if monitored and ((budget is not None and rss >= budget) or low_headroom):
                        item["status"] = "resource_limit"
                        terminate(proc)
                        break
                    try:
                        proc.wait(timeout=2 if monitored else 1)
                    except subprocess.TimeoutExpired:
                        pass
                item["exit_code"] = proc.returncode
        item["elapsed_seconds"] = round(time.monotonic() - started, 3)
        item["observed_peak_rss_bytes"] = peak
        item["children_max_rss_kib"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        item["final_memory"] = memory_snapshot()
        checkpoint()
        print(f"[DONE] {name}; {item['status']}; exit {item['exit_code']}; "
              f"elapsed {item['elapsed_seconds']}s; peak RSS {peak // (1024 * 1024)} MiB", flush=True)
        return item, log, err

    def require(argv, name):
        item, log, err = execute(argv, name)
        if item["status"] != "exited" or item["exit_code"] != 0:
            raise RuntimeError(f"{name}: {item['status']}, exit {item['exit_code']}")
        return log, err

    common = ["cbmc", "--gcc", "--c11", "--arch", "x86_64", "--os", "linux", "--little-endian"]
    files = ["-I", str(SRC), *["-D" + d for d in spec["defines"]],
             str(harness), *[str(SRC / s) for s in spec["sources"]]]
    safety = ["--unwinding-assertions", "--bounds-check", "--pointer-check",
              "--pointer-overflow-check", "--signed-overflow-check",
              "--undefined-shift-check", "--div-by-zero-check"]

    try:
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise RuntimeError("Unexpected verification host")
        require(["git", "-C", str(ROOT), "diff", "--exit-code", spec["source_commit"], "HEAD",
                 "--", "Source", "CMakeLists.txt"], "protected-source-check")
        record["source_sha256"] = {s: sha(SRC / s) for s in spec["sources"]}
        record["harness_sha256"] = sha(harness)
        record["runner_sha256"] = sha(Path(__file__))
        record["configuration_sha256"] = sha(Path(sys.argv[1]))
        version, _ = require(["cbmc", "--version"], "cbmc-version")
        if spec["tool_version"] not in version.read_text():
            raise RuntimeError("Unexpected CBMC version")
        require(["gcc", "--version"], "preprocessor-version")
        help_log, help_err = require(["cbmc", "--help"], "cbmc-help")
        help_text = help_log.read_text(errors="replace") + help_err.read_text(errors="replace")
        for option in ("--show-loops", "--slice-formula", "--unwindset", *safety):
            if option not in help_text:
                raise RuntimeError("Unsupported required option: " + option)
        inventory, _ = require([*common, "--function", spec["inventory_entry"],
                                "--show-loops", *files], "loop-inventory")
        loops = set(re.findall(r"(?m)^\s*Loop\s+([^:\s]+):", inventory.read_text(errors="replace")))
        missing = set(spec["unwindset"]) - loops
        record["loop_inventory"] = sorted(loops)
        record["unwindset"] = spec["unwindset"]
        record["global_unwind"] = spec["global_unwind"]
        checkpoint()
        if missing:
            raise RuntimeError("Unwind IDs absent from actual model: " + ", ".join(sorted(missing)))

        for tid, entry, expected in spec["tests"]:
            control = "CONTROL" in tid
            unwind = 520 if control else spec["global_unwind"]
            args = [*common, "--function", entry, "--unwind", str(unwind), *safety,
                    "--json-ui", "--verbosity", "8"]
            if control:
                # Preserve the exact accepted control-property policy.
                args.append("--retain-trivial-checks")
            else:
                args += ["--slice-formula", "--unwindset",
                         ",".join(f"{k}:{v}" for k, v in sorted(spec["unwindset"].items()))]
            item, log, err = execute([*args, *files], tid, spec["timeout_seconds"], monitored=True)
            result = {"id": tid, "entry": entry, "expected": expected, "status": "inconclusive",
                      "exit_code": item["exit_code"], "execution_status": item["status"],
                      "log": log.name, "stderr": err.name, "unwind": unwind,
                      "unwindset": {} if control else spec["unwindset"]}
            if item["status"] == "exited":
                try:
                    data = json.loads(log.read_text())
                    properties = [p for block in data if isinstance(block, dict) for p in block.get("result", [])]
                    final = [str(b["cProverStatus"]).upper() for b in data if isinstance(b, dict) and "cProverStatus" in b]
                    failed = [p for p in properties if p.get("status") == "FAILURE"]
                    unknown = [p for p in properties if p.get("status") not in ("SUCCESS", "FAILURE")]
                    descriptions = {p.get("description") for p in properties if p.get("status") == "SUCCESS"}
                    required = {"negative control identity"} if entry.endswith("negative") else set()
                    if not control:
                        required.update(spec["required_properties"])
                    result.update(property_count=len(properties), successful_properties=sum(p.get("status") == "SUCCESS" for p in properties),
                                  failed_properties=len(failed), other_properties=len(unknown), tool_status=final,
                                  missing_required_properties=sorted(required - descriptions),
                                  failed_property_details=[{k: p[k] for k in ("property", "description", "sourceLocation") if k in p} for p in failed])
                    if expected == "counterexample":
                        if item["exit_code"] == 10 and final == ["FAILURE"] and len(failed) == 1 and failed[0].get("description") == "positive control must fail" and not unknown:
                            result["status"] = "control_qualified"
                    elif (item["exit_code"] == 0 and final == ["SUCCESS"] and properties
                          and not failed and not unknown and required <= descriptions):
                        result["status"] = "control_qualified" if control else "verified"
                    elif failed:
                        result["status"] = "review_required"
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    result["parse_error"] = str(exc)
            record["tests"].append(result)
            (out / (tid + ".result.json")).write_text(json.dumps(result, indent=2) + "\n")
            checkpoint()
            print(f"[RESULT] {tid}: {result['status']}", flush=True)
            if control and result["status"] != "control_qualified":
                raise RuntimeError("Control failed: " + tid)
            if STOP is not None:
                raise RuntimeError(f"Interrupted by signal {STOP}")
        record["controls_qualified"] = len(record["tests"]) >= 2 and all(t["status"] == "control_qualified" for t in record["tests"][:2])
        record["status"] = ("verified" if record["controls_qualified"] and len(record["tests"]) == len(spec["tests"])
                            and all(t["status"] == "verified" for t in record["tests"][2:]) else "review_required")
    except Exception as exc:
        record["error"] = str(exc)
        record["status"] = "interrupted" if STOP is not None else "review_required"
        print(f"[FAIL] {exc}", flush=True)
    finally:
        record["artifacts"] = {p.name: sha(p) for p in sorted(out.iterdir()) if p.is_file() and p.name not in ("results.json", "results.json.tmp", "SHA256SUMS")}
        checkpoint()
        (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(out.iterdir()) if p.is_file() and p.name != "SHA256SUMS"))
        print(json.dumps({k: record[k] for k in ("status", "tests", "controls_qualified", "error") if k in record}, indent=2), flush=True)
    return 0 if record["status"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
