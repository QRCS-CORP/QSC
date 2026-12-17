"""QSA-10A/B: exact, bounded SMT checks of selected source-derived contracts."""
import argparse
import ctypes
import ctypes.util
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ROOT / "Source/QSC"
BASE = "edaab8bed402a08d1c2716492545553abf59afb0"

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def body(filename, name):
    path = SOURCE / filename
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")
    match = re.search(r"(?m)^[^\n]*\b" + re.escape(name) + r"\([^\n]*\)\s*\{", text)
    if not match:
        raise ValueError("Source function not found: " + name)
    start = match.end()
    depth = 1
    end = start
    while depth:
        if text[end] == "{":
            depth += 1
        elif text[end] == "}":
            depth -= 1
        end += 1
    return text[start:end-1], {"source": filename, "source_sha256": sha256(raw), "function": name, "body_sha256": sha256(text[start:end-1].encode())}

def anchor(filename, name, tokens):
    text, meta = body(filename, name)
    normalized = re.sub(r"\s+", "", text)
    if not all(re.sub(r"\s+", "", t) in normalized for t in tokens):
        raise ValueError("Source contract changed: " + name)
    return meta

class Solver:
    def __init__(self):
        lib = ctypes.util.find_library("z3")
        if not lib:
            raise RuntimeError("libz3 is required")
        self.z = ctypes.CDLL(lib)
        ptr = ctypes.c_void_p
        for name, args, result in (
            ("Z3_mk_config", [], ptr), ("Z3_mk_context", [ptr], ptr),
            ("Z3_del_config", [ptr], None), ("Z3_del_context", [ptr], None),
            ("Z3_eval_smtlib2_string", [ptr, ctypes.c_char_p], ctypes.c_char_p),
            ("Z3_get_version", [ctypes.POINTER(ctypes.c_uint)]*4, None)):
            func = getattr(self.z, name)
            func.argtypes, func.restype = args, result
        version = [ctypes.c_uint() for _ in range(4)]
        self.z.Z3_get_version(*(ctypes.byref(x) for x in version))
        self.version = ".".join(str(x.value) for x in version)

    def check(self, smt):
        cfg = self.z.Z3_mk_config()
        ctx = self.z.Z3_mk_context(cfg)
        self.z.Z3_del_config(cfg)
        try:
            return self.z.Z3_eval_smtlib2_string(ctx, smt.encode()).decode().strip()
        finally:
            self.z.Z3_del_context(ctx)

def bv(n, bits):
    return f"(_ bv{n} {bits})"

def define(name, bits, value):
    return f"(define-fun {name} () (_ BitVec {bits}) {value})\n"

def declare(name, bits):
    return f"(declare-const {name} (_ BitVec {bits}))\n"

def extract(h, l, val):
    return f"((_ extract {h} {l}) {val})"

def zx(n, val):
    return f"((_ zero_extend {n}) {val})"

def concat(parts):
    result = parts[0]
    for p in parts[1:]:
        result = f"(concat {result} {p})"
    return result

def selection(bits):
    zero, ones = bv(0,bits), bv(2**bits-1,bits)
    expr = "(bvor (bvand a m) (bvand b (bvnot m)))"
    return declare("a",bits)+declare("b",bits)+declare("m",bits)+f"(assert (or (= m {zero}) (= m {ones})))\n", f"(= {expr} (ite (= m {ones}) a b))"

def subtract_word():
    n = 64
    script = declare("x",n)+declare("y",n)+declare("c",n)
    script += define("cb",n,"(bvand c (_ bv1 64))")
    script += define("t0",n,"(bvsub x y)") + define("r",n,"(bvsub t0 cb)")
    script += define("b1",n,"(ite (bvugt t0 x) (_ bv1 64) (_ bv0 64))")
    script += define("bo",n,"(bvor b1 (ite (bvugt r t0) (_ bv1 64) (_ bv0 64)))")
    script += define("wide",65,f"(bvsub {zx(1,'x')} (bvadd {zx(1,'y')} {zx(1,'cb')}))")
    return script, f"(and (= r {extract(63,0,'wide')}) (= bo {zx(63,extract(64,64,'wide'))}))"

def clamp(length, operations):
    # Unchanged bytes are included in the frame property. The model represents a non-null array.
    script = ""
    terms = []
    conditions = []
    for i in range(length):
        name = "v"+str(i)
        script += declare(name,8)
        value = name
        for index,op,n in operations:
            if index == i:
                value = {"&":f"(bvand {value} {bv(n,8)})", "|":f"(bvor {value} {bv(n,8)})", "=":bv(n,8)}[op]
        terms.append(value)
        script += define("r"+str(i),8,value)
        if not any(index==i for index,_,_ in operations):
            conditions.append(f"(= r{i} {name})")
    result = concat(["r"+str(i) for i in reversed(range(length))])
    script += define("scalar",length*8,result)
    return script, conditions

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    out = args.destination
    out.mkdir(parents=True,exist_ok=False)
    solver = Solver()
    results = []

    def prove(test_id, scope, model, property_, sources=(), assumptions=()):
        smt = "(set-logic QF_BV)\n(set-option :timeout 60000)\n"+model+"\n(assert (not "+property_+"))\n(check-sat)\n"
        path = out/(test_id+".smt2")
        path.write_text(smt)
        result = solver.check(smt)
        (out/(test_id+".log")).write_text(result+"\n")
        results.append(dict(test_id=test_id,scope=scope,solver_result=result,status="proved_bounded_model" if result=="unsat" else "not_proved",source_anchors=list(sources),assumptions=list(assumptions),model_sha256=sha256(path.read_bytes())))
        print(("PASS" if result=="unsat" else "REVIEW"),test_id,scope,flush=True)

    for name, file in (("ECDH-P256","ecdhp256.c"),("ECDSA-P256","ecdsap256.c")):
        stem=file[:-2]
        a=anchor(file,stem+"_field_select",["for (i = 0U; i < 8U; ++i)","r[i] = (a[i] & mask) | (b[i] & ~mask);"])
        m,p=selection(32)
        prove("QSA-"+name+"-SMT-SELECT-001","32-bit conditional selection",m,p,[a],["mask is zero or all ones; limb index public; model not a compiler trace"])

    for name, file in (("ECDH-P384","ecdhp384.c"),("ECDSA-P384","ecdsap384.c"),("ECDH-P521","ecdhp521.c"),("ECDSA-P521","ecdsap521.c")):
        stem=file[:-2]
        result="result" if "384" in name else "z"
        a=anchor(file,stem+"_word_sub",["cb = *borrow & 1U;","t0 = x - y;","c1 = (uint64_t)(t0 > x);",f"{result} = t0 - cb;",f"*borrow = c1 | (uint64_t)({result} > t0);"])
        m,p=subtract_word()
        prove("QSA-"+name+"-SMT-SUB-001","portable 64-bit word subtraction and borrow",m,p,[a],["unsigned C arithmetic; non-null borrow pointer; intrinsic alternative excluded"])

    encode=anchor("ecdsa.c","qsc_ecdsa_publickey_to_sec1",["secpub[0U] = 0x04U;","qsc_memutils_copy(secpub + 1U, publickey, QSC_ECDSA_PUBLICKEY_SIZE);"])
    decode=anchor("ecdsa.c","qsc_ecdsa_publickey_from_sec1",["if (secpub[0U] == 0x04U)","qsc_memutils_copy(publickey, secpub + 1U, QSC_ECDSA_PUBLICKEY_SIZE);"])
    for curve,size in (("P256",64),("P384",96),("P521",132)):
        bits=size*8
        model=declare("payload",bits)+define("encoding",bits+8,f"(concat #x04 payload)")
        prove("QSA-ECDSA-"+curve+"-SMT-SEC1-001","uncompressed public-key encoding roundtrip",model,f"(and (= {extract(bits+7,bits,'encoding')} #x04) (= {extract(bits-1,0,'encoding')} payload))",[encode,decode],["valid disjoint buffers of specified sizes; copy behaves as specified; no mathematical point validation claim"])

    a25519=anchor("ed25519.c","ed25519_xclamp",["k[0U] &= 248;","k[31U] &= 127;","k[31U] |= 64;"])
    ed25519=anchor("ed25519.c","qsc_sc25519_clamp",["t[0U] &= 248;","t[31U] &= 127;","t[31U] |= 64;"])
    for alg,a in (("X25519",a25519),("ED25519",ed25519)):
        model,frame=clamp(32,[(0,"&",248),(31,"&",127),(31,"|",64)])
        conditions=frame+["(= ((_ extract 2 0) scalar) #b000)","(= ((_ extract 255 254) scalar) #b01)"]
        prove("QSA-"+alg+"-SMT-CLAMP-001","RFC scalar mask and frame",model,"(and "+" ".join(conditions)+")",[a],["32-byte allocated buffer; direct bitwise translation; initial copy or seed expansion excluded"])

    a=anchor("ed448.c","qsc_sc448_clamp",["k[0U] &= 252U;","k[55U] |= 128U;"])
    model,frame=clamp(56,[(0,"&",252),(55,"|",128)])
    prove("QSA-X448-SMT-CLAMP-001","RFC 7748 scalar mask and frame",model,"(and "+" ".join(frame+["(= ((_ extract 1 0) scalar) #b00)","(= ((_ extract 447 447) scalar) #b1)"])+")",[a],["56-byte allocated buffer"])
    a=anchor("eddsa448.c","qsc_sc448_prune_secret",["k[0U] &= 0xFCU;","k[55U] |= 0x80U;","k[56U] = 0x00U;"])
    model,frame=clamp(57,[(0,"&",252),(55,"|",128),(56,"=",0)])
    prove("QSA-ED448-SMT-PRUNE-001","RFC 8032 scalar pruning and frame",model,"(and "+" ".join(frame+["(= ((_ extract 1 0) scalar) #b00)","(= ((_ extract 455 448) scalar) #x00)","(= ((_ extract 447 447) scalar) #b1)"])+")",[a],["57-byte allocated buffer; seed expansion excluded"])

    for name,p,bits in (("P256",2**256-2**224+2**192+2**96-1,256),("P384",2**384-2**128-2**96+2**32-1,384),("P521",2**521-1,521),("25519",2**255-19,255),("448",2**448-2**224-1,448)):
        n=bits+1
        model=declare("x",n)+define("p",n,bv(p,n))+f"(assert (bvult x {bv(2*p,n)}))\n"
        model+=define("r",n,"(ite (bvult x p) x (bvsub x p))")
        prove("QSA-FIELD-"+name+"-SMT-RANGE-001","abstract conditional reduction range and congruence",model,"(and (bvult r p) (or (= x r) (= x (bvadd r p))))",assumptions=["0 <= x < 2p; standard domain modulus; specification-level model, not an implementation reduction proof"])

    record=dict(campaign="QSA-10A/QSA-10B",base=BASE,solver="Z3 "+solver.version,scope="source-anchored bounded models and specification-level range checks; no whole-library or binary CT proof; CBMC not executed",results=results)
    (out/"results.json").write_text(json.dumps(record,indent=2)+"\n")
    (out/"SHA256SUMS").write_text("".join(f"{sha256(f.read_bytes())}  {f.name}\n" for f in sorted(out.iterdir()) if f.name!="SHA256SUMS"))
    if any(r["status"]!="proved_bounded_model" for r in results):
        raise SystemExit(1)

if __name__=="__main__":
    main()
