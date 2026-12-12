"""Exact arithmetic obligations for the documented RCS counter and KDF model.

The solver checks the negation of each stated integer theorem. These are model
properties, not implementation equivalence or cryptanalytic security bounds.
"""
import json
import sys
from pathlib import Path
import z3

def main():
    out=Path(sys.argv[1])
    out.mkdir(parents=True,exist_ok=True)
    n,b,l,c=z3.Ints("nonce blocks length cumulative")
    max64=2**64-1
    max256=2**256-1
    cases=[]
    def prove(id,description,assumptions,conclusion):
        solver=z3.Solver()
        solver.set(timeout=30000)
        solver.add(*assumptions,z3.Not(conclusion))
        (out/(id+".smt2")).write_text(solver.to_smt2())
        r=solver.check()
        cases.append({"id":id,"property":description,"negated_obligation":str(r),"status":"verified_model" if r==z3.unsat else "review_required"})
        print(id,r,flush=True)
    valid=[n>=0,n<=max256,b>=0,b<=max256-n]
    prove("RCS-P12-01","Accepted counter advancement stays within 256 bits",valid,n+b<=max256)
    a0,a1,a2,a3=z3.Ints("low limb1 limb2 limb3")
    base=2**64
    limbs=[z3.And(a>=0,a<=max64) for a in (a0,a1,a2,a3)]
    guard=z3.Or(a1!=max64,a2!=max64,a3!=max64,b<=max64-a0)
    prove("RCS-P12-05","Four-limb guard matches full-width counter advancement for uint64 block counts",
          limbs+[b>=0,b<=max64,n==a0+base*a1+base**2*a2+base**3*a3],
          guard==(n+b<=max256))
    i,j=z3.Ints("i j")
    prove("RCS-P12-02","Distinct consumed block positions have distinct integer counter values",valid+[i>=0,j>=0,i<b,j<b,i!=j],n+i!=n+j)
    prove("RCS-P12-03","Ceiling block count covers a public byte length",[l>=0,l<=max64,b==l/32+z3.If(l%32!=0,1,0)],z3.And(32*b>=l,32*b-l<32))
    prove("RCS-P12-04","Accepted cumulative payload and final length encoding fit uint64",[c>=1,c<=max64-40,l>=0,l<=max64-40-c],c+l+40<=max64)
    q,r,k=z3.Ints("round_key_bytes rate mac_key_bytes")
    offset=z3.Int("next_squeeze_offset")
    for keysize,rounds,rate in ((32,14,136),(32,22,136),(64,21,72),(64,30,72)):
        count=32*(rounds+1)
        prove(f"RCS-P06-{keysize}-{rounds}","Nonoverlapping selected round-key and MAC-key output ranges",[q==count,r==rate,k==keysize,offset==((q+r-1)/r)*r],z3.And(offset>=q,offset+k>offset,k<=r))
    result={"schema_version":"1.0","component":"RCS","evidence_class":"recomputed","tool_version":z3.get_version_string(),"scope":"Integer model of public counter arithmetic and output slicing. No proof of keyed-XOF pseudorandomness, implementation correspondence, or authentication security.","tests":cases}
    (out/"results.json").write_text(json.dumps(result,indent=2)+"\n")
    return 0 if all(c["status"]=="verified_model" for c in cases) else 1

if __name__=="__main__":
    sys.exit(main())
