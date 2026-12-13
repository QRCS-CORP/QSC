"""QSA-05A exact arithmetic and inverse checks, plus empirical diffusion.
These are structural and empirical results, not full-cipher security bounds.
"""
import json
import random
import sys
from pathlib import Path
from z3 import Int, Solver, If, And, Not, unsat, get_version_string
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"References"))
from reference import GROUPS,ROTATIONS,MASK,quarter,rol,permute_csx,block
out=Path(sys.argv[1])
records=[]
def inverse(s,indices,rot):
    a,b,c,d=indices
    p,q,r,t=rot
    s[b]=rol(s[b],64-t)^s[c]
    s[c]=(s[c]-s[d])&MASK
    s[d]=rol(s[d],64-r)^s[a]
    s[a]=(s[a]-s[b])&MASK
    s[b]=rol(s[b],64-q)^s[c]
    s[c]=(s[c]-s[d])&MASK
    s[d]=rol(s[d],64-p)^s[a]
    s[a]=(s[a]-s[b])&MASK
rng=random.Random(20261212)
for rounds in (20,40):
    for _ in range(256):
        x=[rng.getrandbits(64) for _ in range(16)]
        y=permute_csx(x,rounds)
        for _ in range(rounds//2):
            for indices,rot in reversed(list(zip(GROUPS,ROTATIONS))):
                inverse(y,indices,rot)
        assert x==y
    records.append({"id":"QSA-CSX-DES-INVERSE-"+str(rounds),"status":"passed","scope":"256 deterministic inverse trials of pre-feed-forward core; general invertibility follows from reversible modular addition, XOR and rotation"})
    distances=[]
    for _ in range(16):
        x=[rng.getrandbits(64) for _ in range(16)]
        y=int.from_bytes(block(x,rounds),"little")
        for i in range(1024):
            z=x.copy()
            z[i//64]^=1<<(i%64)
            distances.append((y^int.from_bytes(block(z,rounds),"little")).bit_count())
    records.append({"id":"QSA-CSX-DES-DIFFUSION-"+str(rounds),"status":"measured","scope":"16 public states, each single input bit flipped; feed-forward output Hamming distance; no security threshold or characteristic bound","samples":len(distances),"minimum":min(distances),"maximum":max(distances),"mean":sum(distances)/len(distances)})
def prove(id,assumptions,conclusion):
    s=Solver()
    s.add(*assumptions,Not(conclusion))
    (out/(id+".smt2")).write_text(s.to_smt2())
    result=s.check()
    records.append({"id":id,"status":str(result),"expected":"unsat"})
    assert result==unsat
M=2**64
lo,hi,n,b,c=Int("lo"),Int("hi"),Int("n"),Int("b"),Int("c")
prove("QSA-CSX-DES-COUNTER",[lo>=0,lo<M,hi>=0,hi<M,n>0,n<M,b==n/128+If(n%128==0,0,1),If(hi==M-1,b<=M-1-lo,True)],hi*M+lo+b<M*M)
prove("QSA-CSX-DES-LENGTH",[c>=0,c<M,n>0,n<M-c],c+n<M)
prove("QSA-CSX-DES-SLICES",[],And(64<=72,72+64<=144))
(out/"results.json").write_text(json.dumps({"component":"CSX","source_commit":"023889ab3573c1be6fb4bb340aa5bbe59f4fa407","status":"executed_review_pending","z3_version":get_version_string(),"tests":records},indent=2)+"\n")
print(json.dumps(records,indent=2))
