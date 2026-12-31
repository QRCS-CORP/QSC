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

QSA-LEAN-04. Check CSX-06 in the pinned workspace. Reuse the shared qualification.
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
OUT = TEMP / "qsa-lean-04-online"
BUILD = TEMP / "online-build"
HERE = Path(__file__).resolve().parent
COMMON = QSC / "Assurance/Common/Toolchain/Lean4"
WORKFLOW = ".github/workflows/assurance-qsa-lean-04-online.yml"
EXPORT = "QRCS.CSX.onlineSecurity"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(*args):
    return subprocess.check_output(args, text=True).strip()


def record(name, data):
    (OUT / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def prerequisites(component, claims, fixed):
    """Bind CSX-02 through CSX-04 to their measured inputs and retained archives."""
    import hashlib
    import json

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    pins = [
        ("Keys", 53010227041, "ac77c2d1f34ff001a187af1fffb7f92ea93f37c33ce9aed8072864e5ca4dd43c"),
        ("Counter", 53021060616, "fe740e378c878442d8b1c21aaaa5259af20ce4cd7cc408563f3790dd61c1a21d"),
        ("Record", 53034496314, "0dedc1f573924d8826424b258994577d0ab22b833c431cb0006bb3c0afbf081c"),
    ]
    frozen = fixed["components"]["CSX"]
    required = frozen["objectives"][5]["requires"]
    if frozen["objectives"][5]["id"] != "CSX-06" or required != ["CSX-02", "CSX-03", "CSX-04"]:
        raise ValueError("CSX-06 prerequisite register changed")
    evidence = []
    for i, (folder, run, pin) in enumerate(pins, 1):
        base = component / folder
        doc = base / "Results/evidence-review.json"
        if digest(doc) != pin:
            raise ValueError("Changed CSX-06 prerequisite review in " + folder)
        prior = json.loads(doc.read_bytes())
        artifact = prior["artifact"]
        plan = json.loads((base / "plan.json").read_bytes())
        target = frozen["objectives"][i]
        credit = claims["construction_objectives"][i]
        if not (digest(base / "plan.json") == prior["plan_sha256"] and
                credit["id"] == target["id"] == prior["objective"] == plan["objective"] == required[i - 1] and
                credit["class"] == target["class"] == prior["class"] == "exact" and
                credit["disposition"] == credit["review"]["disposition"] == "checked exact" and
                credit["statement"] == target["statement"] == prior["statement"] and
                credit["requires"] == target["requires"] == prior["requires"] and
                credit["declaration"] == target["declaration"] == prior["declaration"] == plan["declaration"] and
                credit["type"] == prior["type"] == plan["type"] and
                credit["assumptions"] == prior["assumptions"] == plan["assumptions"] == [] and
                credit["profiles"] == prior["profiles"] == plan["profiles"] == claims["profiles"] == frozen["profiles"] and
                credit["axioms"] == prior["axioms"] and credit["job_id"] == prior["job_id"] and
                credit["run_id"] == prior["run_id"] == run and credit["artifact_id"] == artifact["id"] and
                credit["measured_commit"] == prior["measured_commit"] and
                claims["source_commit"] == prior["source_commit"] == fixed["source_commit"] and
                credit["source_blobs"] == prior["source_blobs"] == plan["source_blobs"] and
                credit.get("prerequisites", []) == prior.get("prerequisites", []) == plan.get("prerequisites", []) and
                plan["files"] == prior["verified_inputs"] and
                digest(base / "Results" / artifact["path"]) == artifact["sha256"] == credit["artifact_sha256"]):
            raise ValueError("CSX-06 prerequisite mismatch in " + folder)
        for path, expected in prior["verified_inputs"].items():
            if path.endswith((".lean", ".py")) and digest(base / path.split("/")[-1]) != expected:
                raise ValueError("Prior input changed " + path)
        evidence.append({"id": credit["id"], "run_id": run, "review_sha256": pin,
                         "artifact_sha256": artifact["sha256"], "measured_commit": prior["measured_commit"]})
    return evidence


def check_online_source(qsc, lean_files):
    """Bind the retained-state interfaces to the sources shared with CSX-02, CSX-03 and CSX-04."""
    import hashlib
    import re

    def check(ok, label):
        if not ok:
            raise ValueError("CSX-06 source correspondence failed for " + label)

    def compact(text):
        return "".join(text.split())

    def source(name, pin):
        data = (qsc / "Source/QSC" / name).read_bytes()
        check(hashlib.sha256(data).hexdigest() == pin, name)
        return re.sub(r"/\*.*?\*/", "", data.decode(), flags=re.S)

    def body(text, name):
        found = re.findall(r"^\w[\w ]+ " + name + r"\([^;{]+\)\s*\{(.*?)^\}", text, re.M | re.S)
        check(len(found) == 1, name)
        return compact(found[0])

    # Reuse the detailed source reviews at identical byte hashes.
    c = source("csx.c", "1c648cbd1f79009706423a23e4b06a1e000f3b1a77b3d467782ef7af7c23d07b")
    h = source("csx.h", "4d964fa1914acaa5a3ddeb769dfe8ddf129d6abbf59453b14fc2886e118455a9")
    u = source("intutils.c", "8a539df59cafd3e0385e06ec6e2cb859455799dcb14c473b48fde2a4c376f9c6")
    s = source("sha3.c", "f1e1ecf2148d52578167706212d8c9621d676867b147587fd69bee23474c8385")
    sh = source("sha3.h", "5763baca92478844da591f82ab5f6cbcc3d347b0a180232a5f2be7435a4f54a0")
    check("#if!defined(QSC_CSX_AUTHENTICATED)#defineQSC_CSX_AUTHENTICATED#endif" in compact(h) and
          "#ifdefined(QSC_CSX_EXTENDED_ROUND_COUNTS)#defineCSX_ROUND_COUNT40UL"
          "#else#defineCSX_ROUND_COUNT20UL#endif" in compact(c), "authenticated round profiles")
    for key, width in {"BLOCK": 128, "NONCE": 16, "KEY": 64, "MAC": 64, "STATE": 16}.items():
        check(re.findall(r"^#define QSC_CSX_" + key + r"_SIZE (\d+)U$", h, re.M) == [str(width)], key)
    for token in ["512_RATE 72U", "STATE_BYTE_SIZE 200U", "PERMUTATION_ROUNDS 24U", "CSHAKE_DOMAIN_ID 0x04U", "KMAC_DOMAIN_ID 0x04U"]:
        check("#define QSC_KECCAK_" + token in sh, token)
    check("qsc_keccak_rate_512=0x48U," in compact(sh), "Keccak rate")
    check("#define CSX_NAME_SIZE 14UL" in c and
          "csx_name[CSX_NAME_SIZE]={" + ",".join(f"0x{x:02X}U" for x in b"CSX512-KMAC512") + "};"
          in compact(c), "effective name")
    init = body(c, "qsc_csx_initialize").split("#else")[0]
    check("ctx->counter=0U;ctx->encrypt=encryption;" in init and compact("""
        uint8_t nme[CSX_NAME_SIZE]={0U};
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
    """) in init, "single initialization and successive rate-block keys")
    scalar = body(c, "csx_permute_p1024c")
    stores = "".join(f"qsc_intutils_le64to8(output{('+' + str(8*i)) if i else ''},X{i}+ctx->state[{i}U]);"
                     for i in range(16))
    check("size_tctr=CSX_ROUND_COUNT;while(ctr!=0U){" in scalar and
          scalar.endswith("ctr-=2;}" + stores), "post-feed-forward output")
    check("csx_permute_p1024c(ctx,tmp);qsc_memutils_xor(tmp,input+oft,QSC_CSX_BLOCK_SIZE);"
          in body(c, "csx_transform"), "stream application")
    # The only KMAC key setup occurs in context initialization. The
    # nonfinal path returns plaintext immediately to the quarantining caller.
    check(compact(c).count("qsc_kmac_initialize(") == 1, "only one KMAC setup site")
    check(body(c, "csx_transform_valid").endswith(compact("""
        res = length != 0U && length < UINT64_MAX - ctx->counter;
        #if defined(QSC_CSX_AUTHENTICATED)
        res = res && ctx->kstate.position < QSC_KECCAK_512_RATE &&
              (finalize == false || length <= SIZE_MAX - QSC_CSX_MAC_SIZE);
        #else
        (void)finalize;
        #endif
        blocks = (uint64_t)(length / QSC_CSX_BLOCK_SIZE) + (uint64_t)(length % QSC_CSX_BLOCK_SIZE != 0U);
        res = res && (ctx->state[13U] != UINT64_MAX || blocks <= UINT64_MAX - ctx->state[12U]);
        return res;
    """)), "nonempty call, cumulative bytes, KMAC position, tag space and counter successor")
    check(body(c, "qsc_csx_dispose") == "QSC_ASSERT(ctx!=NULL);if(ctx!=NULL){"
          "qsc_memutils_secure_erase(ctx,sizeof(qsc_csx_state));ctx->counter=UINT64_MAX;}", "disposal")
    check(body(c, "qsc_csx_set_associated").split("#else")[0].endswith(compact("""
        if (ctx!=NULL && ctx->counter!=UINT64_MAX && data!=NULL && length!=0U && length<=UINT32_MAX) {
            uint8_t code[sizeof(uint32_t)]={0U}; csx_mac_update(ctx,data,length);
            qsc_intutils_le32to8(code,(uint32_t)length); csx_mac_update(ctx,code,sizeof(code));
        } else if (ctx!=NULL && (length>UINT32_MAX || (data==NULL && length!=0U))) { qsc_csx_dispose(ctx); }
    """)), "AAD omission, length and disposal")
    check(body(c, "csx_finalize") == compact("""
        uint8_t ctr[sizeof(uint64_t)]={0U}; qsc_intutils_le64to8(ctr,ctx->counter);
        csx_mac_update(ctx,ctr,sizeof(ctr));
        qsc_kmac_finalize(&ctx->kstate,qsc_keccak_rate_512,output,QSC_CSX_MAC_SIZE);
    """), "cumulative byte suffix")
    for n in [4, 8]:
        check(body(u, f"qsc_intutils_le{n*8}to8") == "QSC_ASSERT(output!=NULL);" + "".join(
            f"output[{i}U]=(uint8_t)" + (f"(value>>{8*i})" if i else "value") + "&0xFFU;"
            for i in range(n)), "little-endian field")
    check(body(u, "qsc_intutils_verify") == "QSC_ASSERT(a!=NULL);QSC_ASSERT(b!=NULL);uint8_td;d=0U;"
          "for(size_ti=0U;i<length;++i){d|=(a[i]^b[i]);}returnd;", "full comparison")
    transform = "csx_transform(ctx,output,input,length);"
    accept = transform + "res=true;"
    for name, flag in [("qsc_csx_transform", "true"), ("qsc_csx_extended_transform", "finalize")]:
        begin = ("QSC_ASSERT(ctx!=NULL);QSC_ASSERT(output!=NULL);QSC_ASSERT(input!=NULL);boolres;res=false;"
                 "if(ctx!=NULL&&output!=NULL&&input!=NULL&&csx_transform_valid(ctx,length," + flag + ")){"
                 "#ifdefined(QSC_CSX_AUTHENTICATED)uint8_tncopy[QSC_CSX_NONCE_SIZE]={0U};"
                 "qsc_intutils_le64to8(ncopy,ctx->state[12U]);"
                 "qsc_intutils_le64to8(ncopy+sizeof(uint64_t),ctx->state[13U]);"
                 "ctx->counter+=length;csx_mac_update(ctx,ncopy,sizeof(ncopy));if(ctx->encrypt){")
        emit = "csx_finalize(ctx,output+length);"
        verify = ("csx_finalize(ctx,code);if(qsc_intutils_verify(code,input+length,QSC_CSX_MAC_SIZE)==0U){"
                  + accept + "}else{qsc_csx_dispose(ctx);}")
        if flag == "finalize":
            emit = "if(finalize==true){" + emit + "}"
            verify = "if(finalize==true){" + verify + "}else{" + accept + "}"
        expected = (begin + transform + "csx_mac_update(ctx,output,length);" + emit + "res=true;}else{"
                    "uint8_tcode[QSC_CSX_MAC_SIZE]={0U};csx_mac_update(ctx,input,length);" + verify +
                    "qsc_memutils_secure_erase(code,sizeof(code));}")
        actual = body(c, name)
        check(actual.split("#else")[0] == expected and actual.endswith("#endif}returnres;"), name)

    for name, operation in [
        ("qsc_cshake_initialize", "qsc_keccak_absorb(ctx,rate,key,keylen,QSC_KECCAK_CSHAKE_DOMAIN_ID,"),
        ("qsc_cshake_squeezeblocks", "qsc_keccak_squeezeblocks(ctx,output,nblocks,rate,"),
        ("qsc_kmac_initialize", "qsc_keccak_absorb_key_custom(ctx,rate,key,keylen,custom,custlen,name,sizeof(name),"),
        ("qsc_kmac_update", "qsc_keccak_update(ctx,rate,message,msglen,"),
        ("qsc_kmac_finalize", "qsc_keccak_finalize(ctx,rate,output,outlen,QSC_KECCAK_KMAC_DOMAIN_ID,"),
    ]:
        check(operation + "QSC_KECCAK_PERMUTATION_ROUNDS);" in body(s, name), name)
    check(body(c, "csx_mac_update") == "qsc_kmac_update(&ctx->kstate,qsc_keccak_rate_512,input,length);"
          and body(s, "qsc_kmac_update").endswith(
              "qsc_keccak_update(ctx,rate,message,msglen,QSC_KECCAK_PERMUTATION_ROUNDS);"), "KMAC update")
    check(compact("""
        if (ctx->position!=0U && (msglen>=(size_t)rate-ctx->position)) {
            const size_t RMDLEN=(size_t)rate-ctx->position;
            if (RMDLEN!=0U) { qsc_memutils_copy((ctx->buffer+ctx->position),message,RMDLEN); }
            keccak_fast_absorb(ctx->state,ctx->buffer,(size_t)rate); qsc_keccak_permute(ctx,rounds);
            ctx->position=0U; message+=RMDLEN; msglen-=RMDLEN; }
        while (msglen>=(size_t)rate) {
            keccak_fast_absorb(ctx->state,message,(size_t)rate); qsc_keccak_permute(ctx,rounds);
            message+=(size_t)rate; msglen-=(size_t)rate; }
        if (msglen!=0U) { qsc_memutils_copy((ctx->buffer+ctx->position),message,msglen); ctx->position+=msglen; }
    """) in body(s, "qsc_keccak_update"), "buffered rate blocks")
    check(body(s, "qsc_kmac_finalize") == "qsc_keccak_finalize(ctx,rate,output,outlen,"
          "QSC_KECCAK_KMAC_DOMAIN_ID,QSC_KECCAK_PERMUTATION_ROUNDS);", "KMAC finalization")
    check(body(s, "keccak_right_encode").endswith(
        "for(size_ti=1U;i<=n;++i){buffer[i-1U]=(uint8_t)(value>>(8U*(n-i)));}"
        "buffer[n]=(uint8_t)n;returnn+1U;"), "right encoding")
    finish = body(s, "qsc_keccak_finalize")
    check(finish.endswith(compact("""
        qsc_memutils_copy(pad,ctx->buffer,ctx->position); bitlen=keccak_right_encode(buf,outlen*8U);
        if(ctx->position+bitlen>=(size_t)rate) {
            take=(size_t)rate-ctx->position; qsc_memutils_copy(pad+ctx->position,buf,take);
            keccak_fast_absorb(ctx->state,pad,(size_t)rate); qsc_keccak_permute(ctx,rounds);
            qsc_memutils_clear(pad,sizeof(pad)); bitlen-=take; qsc_memutils_copy(pad,buf+take,bitlen);
            ctx->position=0U;
        } else { qsc_memutils_copy(pad+ctx->position,buf,bitlen); }
        pad[ctx->position+bitlen]=domain;
        if((domain&0x80U)!=0U && ctx->position+bitlen==(size_t)rate-1U) {
            keccak_fast_absorb(ctx->state,pad,(size_t)rate); qsc_keccak_permute(ctx,rounds);
            qsc_memutils_clear(pad,sizeof(pad)); }
        pad[(size_t)rate-1U]|=128U; keccak_fast_absorb(ctx->state,pad,(size_t)rate);
        while(outlen>=(size_t)rate) {
            qsc_keccak_squeezeblocks(ctx,pad,1U,(size_t)rate,rounds); qsc_memutils_copy(output,pad,(size_t)rate);
            output+=(size_t)rate; outlen-=(size_t)rate; }
        if(outlen>0U) {
            qsc_keccak_squeezeblocks(ctx,pad,1U,(size_t)rate,rounds); qsc_memutils_copy(output,pad,outlen); }
        qsc_memutils_secure_erase(ctx->buffer,sizeof(ctx->buffer)); ctx->position=0U; }
        qsc_memutils_secure_erase(pad,sizeof(pad)); qsc_memutils_secure_erase(buf,sizeof(buf));
    """)), "padding, final squeeze and retained state")
    check("while(nblocks>0U){qsc_keccak_permute(ctx,rounds);#ifdefined(QSC_SYSTEM_IS_LITTLE_ENDIAN)"
          "qsc_memutils_copy(output,(constuint8_t*)ctx->state,(size_t)rate);#else"
          "for(size_ti=0U;i<((size_t)rate>>3);++i){qsc_intutils_le64to8((output+sizeof(uint64_t)*i),"
          "ctx->state[i]);}#endifoutput+=(size_t)rate;nblocks--;}" in body(s, "qsc_keccak_squeezeblocks"),
          "squeeze order")
    reference = (qsc / "Assurance/Components/CSX/References/reference.py").read_bytes()
    check(hashlib.sha256(reference).hexdigest() ==
          "1a1c0d7e0dcdd6c65c5820f0ff9316069c11770b8828500dece0bf4cbc6a0f8c", "reference pin")
    ref = compact(reference.decode())
    check("self.key=material[:64]self.mac=Mac(material[72:136])" in ref and
          "((x+y)&MASKforx,yinzip(permute_csx(words,rounds),words))" in ref and
          ref.count("self.mac=Mac(") == 1 and "self.nonce+=1self.total+=len(msg)" in ref and
          "self.a=permute(self.a)defupdate(self,data):self.pending+=data" in ref,
          "reference single initialization and persistent lanes and counters")
    check("RATE=72" in ref and 'ifaad:self.mac.update(aad+len(aad).to_bytes(4,"little"))'
          'self.mac.update(self.nonce.to_bytes(16,"little"))' in ref and
          'self.total+=len(msg)self.mac.update(out)iffinal:self.mac.update(self.total.to_bytes(8,"little"))'
          'out.extend(self.mac.finish())returnbytes(out)' in ref, "reference framing")
    check(compact(r"""
        data=self.pending+right(512)+b"\x04"
        data=bytearray(data+bytes((-len(data))%RATE))
        data[-1]|=128
        for i in range(0,len(data),RATE): self.absorb(data[i:i+RATE])
        self.pending=b""
        return struct.pack("<25Q",*self.a)[:64]
    """) in ref, "reference finalization")
    return {"rounds": [20, 40], "key_bytes": 64, "key_offsets": [0, 72], "name_bytes": 14,
            "block_bytes": 128, "nonce_bytes": 16, "rate": 72, "tag_bytes": 64,
            "aad_length_bytes": 4, "suffix_bytes": 8, "keccak_rounds": 24, "domain": 4,
            "right_encode": [2, 0, 2]}


def check_slices(root, files):
    """Check new excerpts against their measured CSX-02 and CSX-03 origins."""
    def includes(path, begin, end, module):
        body = (root / path).read_text()
        section = body[body.index(begin):body.index(end, body.index(begin))].strip()
        if section not in files[module].read_text():
            raise ValueError("Different prerequisite excerpt in " + module)
    includes("Keys/CsxName.lean", "def defaultName", "/-- Read one byte", "FreshInputs")
    includes("Keys/CsxInit.lean", "/-- cSHAKE input", "def request", "FreshInputs")
    includes("Keys/CsxInit.lean", "def derivedStream", "structure MacInput", "FreshInputs")
    includes("Counter/CtrPad.lean", "theorem pad_byte", "/-- XOR the input", "FreshPad")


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
        require(read("git", "-C", QSC, "hash-object", path) == blob, "Working copy drift " + path)
    row = fixed["components"]["CSX"]["objectives"][5]
    plan = json.loads((HERE / "plan.json").read_text())
    require(plan["objective"] == row["id"] == "CSX-06" and
            plan["declaration"] == row["declaration"] == EXPORT, "Unexpected export")
    expected_imports = ['Mathlib.Algebra.BigOperators.Ring.Finset',
             'Mathlib.Algebra.Order.BigOperators.Group.Finset', 'Mathlib.Algebra.Order.Field.Rat',
             'Mathlib.Data.Fintype.BigOperators', 'Mathlib.Data.Fintype.EquivFin',
             'Mathlib.Data.Fintype.Pi', 'Mathlib.Data.Set.Card',
             'Mathlib.SetTheory.Cardinal.Finite', 'Mathlib.Tactic.FieldSimp',
             'Mathlib.Tactic.Linarith', 'Mathlib.Tactic.NormNum', 'Mathlib.Tactic.Ring']
    require(plan["imports"] == expected_imports and plan["dependencies"] == plan["modules"][:24] and
            plan["source_blobs"] == source and row["class"] == "conditional" and
            row["requires"] == ["CSX-02", "CSX-03", "CSX-04"],
            "Unexpected CSX-06 model or source pins")
    assumptions = ['D bounds replacing the jointly derived 64-byte stream and MAC keys by independent uniform '
     'keys under one uniform master key.',
     'S_r bounds replacing the selected keyed post-feed-forward stream by one uniform function '
     'from 128-bit counters to 128-byte blocks.',
     'O bounds replacement of the full 512-bit online checkpoint tag function on authorized '
     'complete histories by a consistent uniform function. Cover every genuine checkpoint, '
     'verification attempt and replayed prefix, with KMAC continuation after each successful '
     'squeeze.',
     'Each bound covers the indicated simulator class at its charged cost in the same public '
     'Keccak environment for every fixed tape, bit and applicable companion key.']
    domain = (('Classical single-key CSX-512/20 or CSX-512/40 with one effective name and profile. Fixed or '
     'independently authenticated schedule per starting nonce. Exclusive contexts, unique sender '
     'progression, disjoint encrypted counter intervals, nonempty equal-shape chunks and full '
     'tags. Authorized receiver prefixes, external replay filtering and caller quarantine. Failed '
     'verification closes the receiver. Bounded independent coins, work, blocks, checkpoints, '
     'attempts and complete prefix costs including repetitions. Privacy rejects checks. Integrity '
     'stops on first fresh acceptance.'))
    require(plan["standard"] == "QRCS-LEAN-1.0" and
            plan["campaign"] == fixed["components"]["CSX"]["phase"] == "QSA-LEAN-04" and
            plan["profiles"] == claims["profiles"] and plan["domain"] == domain and
            plan["correspondence"] == correspondence and plan["assumptions"] == assumptions and
            plan["type_context"] == "open QRCS.CSX.Counter QRCS.CSX.Record QRCS.CSX.Fresh QRCS.CSX.Online", "Model correspondence mismatch")
    shared = ['RecStream', 'RecBase', 'RecFrame', 'RecDecode', 'RecMac', 'RecFinish', 'RecTag', 'RecState',
     'RecStep', 'RecHistory', 'FreshBase', 'FreshAuth', 'FreshIdeal', 'FreshPad', 'FreshBlind',
     'FreshMass', 'FreshProduct', 'FreshInputs', 'FreshGame', 'FreshCost', 'FreshAudit',
     'FreshView', 'FreshTable', 'FreshPremises']
    new = ['OnlineChain', 'OnlineLink', 'OnlineGame', 'OnlinePermit', 'OnlineScript', 'OnlineAudit',
     'OnlinePolicy', 'OnlineCounts', 'OnlineCost', 'OnlinePremises', 'OnlineHybrid',
     'OnlineBounds', 'OnlineExample', 'OnlineProfiles', 'OnlineSecurity', 'Verify']
    require(plan["modules"] == shared + new, "Unexpected CSX-06 module list")
    require(claims["construction_objectives"][5]["disposition"] == "unproved", "Already credited")
    prereq = prerequisites(HERE.parent, claims, fixed)
    require(prereq == plan["prerequisites"], "Retained results differ")
    # Reuse finite-game helpers. The fresh-context security theorem is not a premise.
    reused = {'id': 'CSX-05',
     'run_id': 53035825644,
     'review_sha256': '13795c084c183a064c2c39a1fec112d720c8054f9baa8e22cf6489c2cb1d0e81',
     'artifact_sha256': 'f4d2041aa8bbccb10cb7cc21786098dc2ae907a9265e9f122e64f3172d835528',
     'modules': ['FreshBase', 'FreshAuth', 'FreshIdeal', 'FreshPad', 'FreshBlind', 'FreshMass',
                 'FreshProduct', 'FreshInputs', 'FreshGame', 'FreshCost', 'FreshAudit',
                 'FreshView', 'FreshTable', 'FreshPremises']}
    require(plan["helper_evidence"] == reused and reused["id"] not in row["requires"],
            "Helper provenance differs")
    fresh = HERE.parent / "Fresh"
    evidence = fresh / "Results/evidence-review.json"
    require(sha(evidence) == reused["review_sha256"], "Helper review differs")
    prior = json.loads(evidence.read_bytes())
    credit = claims["construction_objectives"][4]
    require(credit["id"] == prior["objective"] == reused["id"] and
            credit["disposition"] == "checked conditional" and
            credit["run_id"] == prior["run_id"] == reused["run_id"] and
            credit["type"] == prior["type"] and credit["assumptions"] == prior["assumptions"] and
            prior["source_commit"] == fixed["source_commit"] and
            sha(fresh / "plan.json") == prior["plan_sha256"] and
            sha(fresh / "Results" / prior["artifact"]["path"]) == credit["artifact_sha256"] ==
            prior["artifact"]["sha256"] == reused["artifact_sha256"], "Helper evidence drift")
    for group, names in [("Record", shared[:10]), ("Fresh", reused["modules"])]:
        previous = json.loads((HERE.parent / group / "plan.json").read_bytes())
        for module in names:
            path = str((HERE.parent / group / (module + ".lean")).relative_to(QSC))
            require(plan["files"][path] == previous["files"][path], "Helper drift " + module)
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
    check_slices(HERE.parent, lean_files)
    params = check_online_source(QSC, lean_files)
    print("CSX-06 verified three exact prerequisites, finite helpers, retained lanes and checkpoint paths.")
    imports = {"Std", *plan["imports"]}
    used = set()
    for module in modules:
        body = lean_files[module].read_text()
        require(all(m in imports for m in re.findall(r"^import\s+(\S+)", body, re.M)),
                "Unexpected import in " + module)
        require(not re.search(r"\b(sorry|admit|axiom|unsafe|extern|implemented_by|native_decide)\b", body),
                "Disallowed construct in " + module)
        used.update(re.findall(r"^import\s+(Mathlib\.\S+)", body, re.M))
        imports.add(module)
    require(sorted(used) == plan["imports"], "Imported Mathlib closure mismatch")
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
                          "prerequisites": prereq, "online_parameters": params,
                          "helper_evidence": reused,
                          "online_modules": modules, "prior_exports_retested": False,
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
        execute("lake", "exe", "cache", "get", *plan["imports"])
        execute("lake", "build", *plan["imports"])
    search = read("lake", "env", "printenv", "LEAN_PATH")
    paths = [str(Path(p).resolve()) for p in search.split(os.pathsep) if p]
    os.environ["LEAN_PATH"] = os.pathsep.join([str(BUILD)] + paths)
    require(sha(Path("lake-manifest.json")) == sha(OUT / "lake-manifest.json"), "Lake lock changed")
    actual = {p: read("git", "-C", Path(".lake/packages") / p, "rev-parse", "HEAD")
              for p in lock["dependencies"]}
    require(actual == lock["dependencies"], "Resolved revisions changed")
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
