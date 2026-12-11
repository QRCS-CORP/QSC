"""Exact finite-field checks for the RCS reference round layer.
These are algebraic component properties, not a full-cipher security proof."""
import itertools
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"References"))
from reference import SBOX, MIX, mul

def determinant(matrix):
    n=len(matrix)
    result=0
    for perm in itertools.permutations(range(n)):
        term=1
        for i,j in enumerate(perm):
            term=mul(term,matrix[i][j])
        result^=term
    return result

def main():
    output=Path(sys.argv[1])
    output.mkdir(parents=True,exist_ok=True)
    tests=[]
    tests.append({"id":"RCS-P01-SBOX","property":"S-box bijection over all 256 bytes","passed":len(set(SBOX))==256})
    shifts=(0,1,3,4)
    indexes=[4*((c+shifts[r])%8)+r for c in range(8) for r in range(4)]
    tests.append({"id":"RCS-P01-SHIFT","property":"ShiftRows permutation over 32 positions","passed":sorted(indexes)==list(range(32))})
    count=0
    nonzero=0
    for n in range(1,5):
        for rows in itertools.combinations(range(4),n):
            for cols in itertools.combinations(range(4),n):
                count+=1
                nonzero+=bool(determinant([[MIX[r][c] for c in cols] for r in rows]))
    tests.append({"id":"RCS-P03-MDS","property":"Every square minor of the 4x4 MixColumns matrix is nonzero over GF(2^8); MDS branch number 5","minors_checked":count,"nonzero_minors":nonzero,"passed":count==69 and nonzero==69})
    # XOR by a fixed round key is self-inverse. Combined with the checked
    # component permutations this establishes round invertibility by composition.
    tests.append({"id":"RCS-P01-ROUND","property":"Reference round is a permutation for each fixed round key; composition of bijections","passed":all(t["passed"] for t in tests)})
    record={"schema_version":"1.0","component":"RCS","evidence_class":"recomputed","scope":"Reference round algebra only; implementation equivalence and security reductions require separate evidence.","tests":tests}
    (output/"results.json").write_text(json.dumps(record,indent=2)+"\n")
    print(json.dumps(record,indent=2))
    return 0 if all(t["passed"] for t in tests) else 1

if __name__=="__main__":
    sys.exit(main())
