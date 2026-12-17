"""Calibrate BINSEC on an exact, small, source-derived scalar-mask helper.
This is a proof-tool positive control, not a whole-ECC implementation proof.
Only tool configuration diagnostics on this known bounded helper are retained.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "Proof"))
from binsec_status import complete_binary_proof

ROOT=pathlib.Path(__file__).resolve().parents[4]
OUT=pathlib.Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True,exist_ok=False)
source=ROOT/"Source/QSC/ed25519.c"
data=source.read_text()
m=re.search(r"(?m)^void qsc_sc25519_clamp\([^\n]*\)\s*\{",data)
if not m:
    raise RuntimeError("Pinned source control absent")
end=m.end()
depth=1
while depth:
    depth+=(data[end]=="{")-(data[end]=="}")
    end+=1
body=data[m.start():end]
header=data.split("#include",1)[0]
c=OUT/"control.c"
c.write_text(header+'''#include <stdint.h>
#define QSC_ASSERT(x) ((void)0)
'''+body+'''
/*! \\brief Synthetic symbolic scalar used only for proof-tool calibration. */
uint8_t qsa_control_input[32U] = { 0U };
/*! \\brief Completion marker for the proof boundary. */
volatile uint8_t qsa_control_done;
/*! \\brief End of the bounded positive-control region. */
__attribute__((noinline,used)) void qsa_control_end(void)
{
	qsa_control_done = 1U;
}
/*! \\brief Run the exact scalar-clamp helper over a synthetic input.
 * \\return Zero.
 */
int main(void)
{
	qsc_sc25519_clamp(qsa_control_input);
	qsa_control_end();
	return 0;
}
''')
exe=OUT/"control"
subprocess.run(["gcc","-O2","-g","-static","-no-pie","-fno-pie",str(c),"-o",str(exe)],check=True)
cfg=OUT/"control.cfg"
cfg.write_text("starting from <main>\nwith concrete stack pointer\nsecret global qsa_control_input\nhalt at <qsa_control_end>\nexplore all\n")
r=subprocess.run(["binsec","-sse","-checkct","-sse-script",str(cfg),str(exe)],capture_output=True,text=True,timeout=120)
log=r.stdout+r.stderr
# No counterexample data or instruction addresses are necessary to calibrate the tool.
diagnostic=[]
for line in log.splitlines():
    if re.search(r"(?i)(syntax error|unknown option|unrecognized option|solver|unsupported|unhandled|exception|fatal|error|Program status is|visited paths?|checks pass|complete|total paths|pending paths|discontinued paths|failed assertions)",line):
        if not re.search(r"(?i)(secret[12]|insecurity model|counterexample|0x[0-9a-f]{7,})",line):
            diagnostic.append(line[:500])
safe_log="\n".join(diagnostic)
(OUT/"control.log").write_text(safe_log+"\n")
record=dict(source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),return_code=r.returncode,complete_proof=complete_binary_proof(r.returncode,log),scope="standalone scalar-mask positive control")
(OUT/"results.json").write_text(json.dumps(record,indent=2)+"\n")
print("CALIBRATION",json.dumps(record),flush=True)
print(safe_log,flush=True)
