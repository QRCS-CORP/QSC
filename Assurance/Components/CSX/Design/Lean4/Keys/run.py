"""
/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

QSA-LEAN-04. Check CSX-02 in the pinned workspace. Reuse the shared qualification.
"""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys

QSC = Path(os.environ["GITHUB_WORKSPACE"]) / "qsc"
TEMP = Path(os.environ["RUNNER_TEMP"])
OUT = TEMP / "qsa-lean-04-keys"
BUILD = TEMP / "keys-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-04-keys.yml"
EXPORT = "QRCS.CSX.keyLayout"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def check_key_source(qsc, lean_files):
    """Match the pinned initialization and loading paths without executing C or reference tests."""
    import re

    def check(ok, label):
        if not ok:
            raise ValueError("CSX-02 source correspondence failed for " + label)

    def source(name):
        return re.sub(r"/\*.*?\*/", "", (qsc / "Source/QSC" / name).read_text(), flags=re.S)

    def compact(text):
        return "".join(text.split())

    def body(text, name):
        found = re.findall(r"^\w[\w ]+ " + name + r"\([^;{]+\)\s*\{(.*?)^\}", text, re.S | re.M)
        check(len(found) == 1, name)
        return compact(found[0])

    c, h, u, s, sh = map(source, ["csx.c", "csx.h", "intutils.c", "sha3.c", "sha3.h"])
    check("#if!defined(QSC_CSX_AUTHENTICATED)#defineQSC_CSX_AUTHENTICATED#endif" in compact(h),
          "authenticated profiles")
    for macro, value in {"INFO": 48, "KEY": 64, "MAC": 64, "NONCE": 16, "STATE": 16, "BLOCK": 128}.items():
        check(re.findall(r"^#define QSC_CSX_" + macro + r"_SIZE (\d+)U$", h, re.M) == [str(value)], macro)
    check("#define CSX_NAME_SIZE 14UL" in c and "uint64_t state[QSC_CSX_STATE_SIZE];" in h, "widths")
    name, code = b"CSX512-KMAC512", b"CSX512 KMAC authentication ver. 1c CEX++ library"
    for symbol, width, data in [("csx_name", "CSX_NAME_SIZE", name), ("csx_info", "QSC_CSX_INFO_SIZE", code)]:
        literal = ",".join(f"0x{x:02X}U" for x in data)
        check(f"staticconstuint8_t{symbol}[{width}]={{{literal}}};" in compact(c), symbol)
    check(body(u, "qsc_intutils_min") == "return(a<b)?a:b;", "copy limit")
    init = body(c, "qsc_csx_initialize")
    check(compact("""
        if (ctx!=NULL && keyparams!=NULL && keyparams->key!=NULL && keyparams->nonce!=NULL &&
            keyparams->keylen==QSC_CSX_KEY_SIZE && (keyparams->info!=NULL || keyparams->infolen==0U)) {
        ctx->counter=0U; ctx->encrypt=encryption;
        #if defined(QSC_CSX_AUTHENTICATED)
        qsc_keccak_state kstate;
        uint8_t buf[QSC_KECCAK_512_RATE]={0U}; uint8_t cpk[QSC_CSX_KEY_SIZE]={0U};
        uint8_t mck[QSC_CSX_KEY_SIZE]={0U}; uint8_t nme[CSX_NAME_SIZE]={0U};
        if (keyparams->infolen==0U) { qsc_memutils_copy(nme,csx_name,CSX_NAME_SIZE); }
        else { const size_t INFLEN=qsc_intutils_min(keyparams->infolen,CSX_NAME_SIZE);
               qsc_memutils_copy(nme,keyparams->info,INFLEN); }
        qsc_cshake_initialize(&kstate,qsc_keccak_rate_512,keyparams->key,keyparams->keylen,nme,sizeof(nme),NULL,0U);
        qsc_cshake_squeezeblocks(&kstate,qsc_keccak_rate_512,buf,1U);
        qsc_memutils_copy(cpk,buf,QSC_CSX_KEY_SIZE);
        csx_load_key(ctx,cpk,keyparams->nonce,csx_info);
        qsc_memutils_secure_erase(cpk,sizeof(cpk));
        qsc_cshake_squeezeblocks(&kstate,qsc_keccak_rate_512,buf,1U);
        qsc_memutils_copy(mck,buf,sizeof(mck));
        qsc_memutils_secure_erase(buf,sizeof(buf));
        qsc_memutils_secure_erase((uint8_t*)&ctx->kstate,sizeof(ctx->kstate));
        qsc_kmac_initialize(&ctx->kstate,qsc_keccak_rate_512,mck,sizeof(mck),NULL,0U);
        qsc_memutils_secure_erase(mck,sizeof(mck)); qsc_memutils_secure_erase(nme,sizeof(nme));
        qsc_keccak_dispose(&kstate);
        #else
    """) in init, "authenticated initialization")
    for marker in ["#define QSC_KECCAK_512_RATE 72U", "qsc_keccak_rate_512=0x48U,",
                   "#define QSC_KECCAK_PERMUTATION_ROUNDS 24U", "#define QSC_KECCAK_CSHAKE_DOMAIN_ID 0x04U"]:
        check(compact(marker) in compact(sh), marker)
    check("if(namelen!=0U||custlen!=0U){qsc_keccak_absorb_custom(ctx,rate,custom,custlen,name,namelen,"
          "QSC_KECCAK_PERMUTATION_ROUNDS);qsc_keccak_absorb(ctx,rate,key,keylen,QSC_KECCAK_CSHAKE_DOMAIN_ID,"
          "QSC_KECCAK_PERMUTATION_ROUNDS);}" in body(s, "qsc_cshake_initialize"), "cSHAKE name and key")
    check(body(s, "qsc_cshake_squeezeblocks") ==
          "qsc_keccak_squeezeblocks(ctx,output,nblocks,rate,QSC_KECCAK_PERMUTATION_ROUNDS);", "squeeze")
    check("while(nblocks>0U){qsc_keccak_permute(ctx,rounds);#ifdefined(QSC_SYSTEM_IS_LITTLE_ENDIAN)"
          "qsc_memutils_copy(output,(constuint8_t*)ctx->state,(size_t)rate);#else"
          "for(size_ti=0U;i<((size_t)rate>>3);++i){qsc_intutils_le64to8((output+sizeof(uint64_t)*i),"
          "ctx->state[i]);}#endifoutput+=(size_t)rate;nblocks--;}" in body(s, "qsc_keccak_squeezeblocks"),
          "rate output and advance")
    check("qsc_keccak_absorb_key_custom(ctx,rate,key,keylen,custom,custlen,name,sizeof(name),"
          "QSC_KECCAK_PERMUTATION_ROUNDS);" in body(s, "qsc_kmac_initialize"), "KMAC key")
    check(body(u, "qsc_intutils_le8to64") == "QSC_ASSERT(input!=NULL);return" + "|".join(
        f"((uint64_t)input[{i}U]" + (f"<<{8*i}" if i else "") + ")" for i in range(8)) + ";", "LE64")
    loads, copies, portable = [], "", ""
    for dest, field, start, size in [(0,"key",0,64), (64,"code",0,32), (96,"nonce",0,16), (112,"code",32,16)]:
        target = f"((uint8_t*)ctx->state+{dest}U)" if dest else "(uint8_t*)ctx->state"
        origin = f"({field}+{start}U)" if start else field
        copies += f"qsc_memutils_copy({target},{origin},{size}U);"
        for offset in range(start, start + size, 8):
            addr = f"({field}+{offset}U)" if offset else field
            portable += f"ctx->state[{len(loads)}U]=qsc_intutils_le8to64({addr});"
            loads.append([field, offset])
    check(body(c, "csx_load_key") == "#ifdefined(QSC_SYSTEM_IS_LITTLE_ENDIAN)" + copies +
          "#else" + portable + "#endif", "four byte copies and sixteen word loads")
    ref = (qsc / "Assurance/Components/CSX/References/reference.py").read_text()
    check('RATE=72\nINFO=b"' + code.decode() + '"' in ref, "reference rate and constants")
    check(compact(r"""
        class CSX:
            def __init__(self,key,nonce,info,rounds):
                name=info[:14].ljust(14,b"\0") if info else b"CSX512-KMAC512"
                material=sponge(pad(enc(name)+enc(b""),RATE)+key,RATE,136)
                self.key=material[:64]
                self.mac=Mac(material[72:136])
                self.nonce=int.from_bytes(nonce,"little")
    """) in compact(ref), "reference initialization")
    check('words=struct.unpack("<16Q",self.key+INFO[:32]+self.nonce.to_bytes(16,"little")+INFO[32:])'
          in ref, "reference word layout")
    check("#ifdefined(QSC_CSX_EXTENDED_ROUND_COUNTS)#defineCSX_ROUND_COUNT40UL"
          "#else#defineCSX_ROUND_COUNT20UL#endif" in compact(c), "round selector")
    for file, symbol, data in [("CsxName", "defaultName", name), ("CsxLoad", "codeBytes", code)]:
        expected = "def" + symbol + ":ListOctet:=" + compact(str(list(data)))
        check(expected in compact(lean_files[file].read_text()), "Lean " + symbol)
    check("abbrevBlock:=Fin72→Octet" in compact(lean_files["CsxSqueeze"].read_text()) and
          "abbrevKey:=Fin64→Octet" in compact(lean_files["CsxLoad"].read_text()), "Lean buffer sizes")
    return {"name": list(name), "code": list(code), "key_offsets": [0, 72], "rate": 72,
            "key_size": 64, "loads": loads}


def inputs():
    """Check pinned manifests and retained qualification without executing its controls."""
    for name, digest in {
        "objectives.json": "3edbfd4ace076dfbf402995621bdaaec4452b2bf6cb6d34dfc2e6bc0ac8b28d2",
        "qualification.json": "7742bd6bdb28e76c450d7254f813a5c48600d2966721b3e1e0d5c0b343146305",
        "Results/qualification-review.json": "02f604142e3f4cb23a80e094ad2aa3bd4a5e96c040c129996ad4ad10ac2271b6",
    }.items():
        require(sha(COMMON / name) == digest, "Changed shared input " + name)
    fixed = json.loads((COMMON / "objectives.json").read_text())
    require(sha(COMMON / "inventory.json") == fixed["inventory_sha256"], "Changed inventory")
    inventory = json.loads((COMMON / "inventory.json").read_text())["components"]["CSX"]
    source = dict(inventory["source_blobs"])
    source["Source/QSC/intutils.c"] = "895963ef2f691fdec5f566944fe12396e5c2dc57"
    source["Source/QSC/sha3.c"] = "a42c0a178acd2e51a99ccbce910b4d9a2ea492d7"
    source["Source/QSC/sha3.h"] = "679e3c307e38e5b7d50224b327b6eb01a63bd65d"
    component = QSC / "Assurance/Components/CSX"
    claims = json.loads((HERE.parent / "claims.json").read_bytes())
    require(claims["source_commit"] == fixed["source_commit"] and
            claims["profiles"] == fixed["components"]["CSX"]["profiles"] == ['CSX-512/20', 'CSX-512/40'] and
            claims["module"] == "CSX.lean" and
            claims["module_sha256"] == "d987efe57e35ab40677f5547ec5baccf37bf4fa7bf34dee6462e6b314e34da15",
            "Supporting analysis or profile drift")
    correspondence = {path: inventory["verified_sha256"][path] for path in
                      ['References/reference.py', 'Design/RECONCILIATION.md', 'Design/Proofs/model.py']}
    correspondence["Design/Lean4/CSX.lean"] = claims["module_sha256"]
    for path, digest in correspondence.items():
        require(sha(component / path) == digest, "Reference drift " + path)
    for path, blob in source.items():
        require(read("git", "-C", QSC, "rev-parse", "HEAD:" + path) == blob, "Source drift " + path)
    row = fixed["components"]["CSX"]["objectives"][1]
    plan = json.loads((HERE / "plan.json").read_text())
    require(plan["standard"] == "QRCS-LEAN-1.0" and
            plan["campaign"] == fixed["components"]["CSX"]["phase"] == "QSA-LEAN-04" and
            plan["profiles"] == claims["profiles"], "Unexpected standard or campaign")
    require(plan["objective"] == row["id"] == "CSX-02" and
            plan["declaration"] == row["declaration"] == EXPORT, "Unexpected export")
    require(plan["imports"] == ["Std"] and plan["dependencies"] == [] and
            plan["source_blobs"] == source and row["class"] == "exact" and not row["requires"],
            "Unexpected CSX-02 model or source pins")
    require(plan["correspondence"] == correspondence and plan["assumptions"] == [] and
            plan["type_context"] == "open QRCS.CSX.KeyModel", "Model correspondence mismatch")
    expected = ['CsxLoad', 'CsxName', 'CsxSqueeze', 'CsxInit', 'KeyLayout', 'Verify']
    domain = (
        'Authenticated CSX-512/20 and CSX-512/40. Every 64-byte master key, 16-byte nonce, finite'
        ' byte list for information and arbitrary cSHAKE output function. Two successive 72-byte '
        'blocks supply the two 64-byte key copies. The model covers valid inputs and the two '
        'state-loading paths.'
    )
    require(plan["modules"] == expected and plan["domain"] == domain,
            "Unexpected CSX-02 domain or module list")
    review = json.loads((COMMON / "Results/qualification-review.json").read_bytes())
    require(review["run_id"] == plan["qualification_run"] == 52838402273 and
            review["disposition"] == "qualified" and review["matched_controls"] == 7 and
            sha(COMMON / "Results" / review["artifact"]["path"]) == review["artifact"]["sha256"],
            "Qualification evidence mismatch")
    modules = plan["modules"]
    require(modules and modules[-1] == "Verify" and len(modules) == len(set(modules)) and
            all(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", m) for m in modules), "Invalid build order")
    require({WORKFLOW, str((HERE / "run.py").relative_to(QSC))} <= set(plan["files"]),
            "Missing runner inputs")
    archive = OUT / "inputs"
    archive.mkdir()
    shutil.copyfile(HERE / "plan.json", archive / "plan.json")
    lean_files = {}
    for path, digest in plan["files"].items():
        file = (QSC / path).resolve()
        require(file.is_relative_to(QSC) and sha(file) == digest, "Input mismatch " + path)
        if file.suffix == ".lean":
            require(file.stem not in lean_files, "Duplicate module " + path)
            lean_files[file.stem] = file
        if file.suffix in {".lean", ".py", ".yml"}:
            require(not (archive / file.name).exists(), "Duplicate archive name " + file.name)
            shutil.copyfile(file, archive / file.name)
    require(set(lean_files) == set(modules), "Module list mismatch")
    # Only the two name definitions are reused. No prior proof is imported.
    support = (HERE.parent / "CSX.lean").read_text()
    excerpt = support[support.index("def defaultName"):support.index("theorem nameWidth")].strip()
    require(excerpt in lean_files["CsxName"].read_text(), "Supporting name definitions differ")
    key_data = check_key_source(QSC, lean_files)
    print("CSX-02 verified name and code constants, cSHAKE and KMAC inputs, two squeezes, four copies, sixteen loads and reference slices.")
    imports = {"Std"}
    for module in modules:
        body = lean_files[module].read_text()
        require(all(m in imports for m in re.findall(r"^import\s+(\S+)", body, re.M)),
                "Unexpected import in " + module)
        imports.add(module)
    text = " ".join(lean_files["Verify"].read_text().split())
    prop = " ".join(plan["type"].split())
    require(prop and f"example : {prop} := {EXPORT}" in text and
            text.count("#print axioms " + EXPORT) == 1, "Missing registered type or audit")
    require(sum(p.read_text().count("#print axioms") for p in lean_files.values()) == 1,
            "Unexpected axiom reports")
    BUILD.mkdir()
    for file in lean_files.values():
        shutil.copyfile(file, BUILD / file.name)
    shutil.copyfile(COMMON / "qualification.json", OUT / "qualification.json")
    record("scope.json", {"source": fixed["source_commit"], "source_blobs": source,
                          "objective": row, "qualification_run": 52838402273,
                          "correspondence": correspondence,
                          "key_layout": key_data,
                          "keys_modules": modules, "prior_exports_retested": False,
                          "plan_sha256": sha(HERE / "plan.json")})
    return plan, json.loads((OUT / "qualification.json").read_text())


def prepare(plan, lock):
    """Install the verified release and limit the build to the requested import closure."""
    rev = read("git", "rev-parse", "HEAD")
    require(rev == lock["vcvio"]["commit"], "Workspace mismatch")
    require(read("git", "-C", QSC, "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "Head mismatch")
    require(platform.machine() == lock["architecture"], "Host mismatch")
    for name in ["lean-toolchain", "lake-manifest.json"]:
        shutil.copyfile(name, OUT / name)
    deps = json.loads((OUT / "lake-manifest.json").read_text())["packages"]
    require({p["name"]: p["rev"] for p in deps} == lock["dependencies"], "Lake lock mismatch")
    release = lock["lean"]
    require(Path("lean-toolchain").read_text().strip() == "leanprover/lean4:v" + release["version"],
            "Toolchain mismatch")
    dist, prefix = TEMP / "lean.tar.zst", TEMP / "lean"
    prefix.mkdir()
    os.environ["PATH"] = str(prefix / "bin") + os.pathsep + os.environ["PATH"]
    with (OUT / "build.log").open("w") as log:
        def execute(*args):
            command = shlex.join([str(a) for a in args])
            print(command)
            print(command, file=log, flush=True)
            subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, check=True)

        execute("curl", "--proto", "=https", "--proto-redir", "=https", "--retry", "4",
                "--retry-all-errors", "--connect-timeout", "30", "-fsSL", release["url"], "-o", dist)
        require(sha(dist) == release["sha256"], "Compiler digest mismatch")
        print("Verified Lean SHA-256 " + release["sha256"], file=log, flush=True)
        execute("tar", "--zstd", "-xf", dist, "--strip-components=1", "-C", prefix)
        dist.unlink()
    # The model imports only the standard library bundled with the verified release.
    os.environ["LEAN_PATH"] = str(BUILD)
    actual = {p["name"]: p["rev"] for p in deps}
    lean = read("lean", "--version")
    require("version " + release["version"] + "," in lean, "Wrong Lean release")
    runner = {k: os.getenv(k) for k in ("GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA",
              "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "GITHUB_WORKFLOW_REF",
              "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")}
    record("environment.json", {"runner": runner, "host": platform.platform(), "python": sys.version,
           "vcvio": rev, "dependencies": actual, "imports": plan["imports"], "lean": lean, "lake": read("lake", "--version"),
           "lean_path": os.environ["LEAN_PATH"], "lean_sha256": release["sha256"]})


def prove(plan, lock):
    """Elaborate each listed input once, then audit the exact export and its dependencies."""
    entries = []
    for module in plan["modules"]:
        cmd = ["lean", "-DwarningAsError=true", "-o", module + ".olean", module + ".lean"]
        print(shlex.join(cmd))
        proc = subprocess.run(cmd, cwd=BUILD, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log = proc.stdout
        print(log, end="")
        (OUT / (module + ".log")).write_text(log)
        entries.append({"module": module, "command": cmd, "exit": proc.returncode,
                        "sha256": sha(BUILD / (module + ".lean"))})
        record("commands.json", entries)
        require(proc.returncode == 0 and (BUILD / (module + ".olean")).is_file(), "Failed " + module)
        require(not re.search(r"\b(?:warning|error):", log), "Diagnostics from " + module)
        if module != "Verify":
            require(not log.strip(), "Unexpected output from " + module)
    report = " ".join(log.split())
    match = re.fullmatch("'" + re.escape(EXPORT) + r"' depends on axioms: \[([^\]]+)\]", report)
    if match:
        axioms = [s.strip() for s in match.group(1).split(",")]
    else:
        require(report == f"'{EXPORT}' does not depend on any axioms", "Missing or unexpected report")
        axioms = []
    require(len(set(axioms)) == len(axioms) and set(axioms) <= set(lock["allowed_axioms"]),
            "Unapproved dependencies " + repr(axioms))
    result = {"campaign": "QSA-LEAN-04", "objective": plan["objective"], "declaration": EXPORT,
              "type": plan["type"], "head": os.environ["GITHUB_SHA"], "axioms": sorted(axioms),
              "modules": plan["modules"], "shared_controls_executed": 0, "type_checked": True}
    record("results.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    OUT.mkdir()
    try:
        manifest, qualification = inputs()
        prepare(manifest, qualification)
        prove(manifest, qualification)
    finally:
        files = sorted(p for p in OUT.rglob("*") if p.is_file())
        (OUT / "SHA256SUMS").write_text("".join(
            sha(p) + "  " + str(p.relative_to(OUT)) + "\n" for p in files))
