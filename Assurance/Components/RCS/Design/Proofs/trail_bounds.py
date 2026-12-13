"""QSA-04 author-review mathematical checks; characteristic, not hull or PRP bounds.
Run against the existing component reference.py. No production implementation invoked.
"""
import hashlib
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / 'References'))
from reference import SBOX, MIX, mul


def determinant(matrix):
    n = len(matrix)
    out = 0
    for p in itertools.permutations(range(n)):
        t = 1
        for i, j in enumerate(p):
            t = mul(t, matrix[i][j])
        out ^= t
    return out


def main():
    assert len(SBOX) == len(set(SBOX)) == 256
    dmax, drows, dchecks = 0, {}, 0
    for a in range(1, 256):
        row = [0] * 256
        for x in range(256):
            row[SBOX[x] ^ SBOX[x ^ a]] += 1
        assert sum(row) == 256 and row[0] == 0
        m = max(row)
        dmax = max(dmax, m)
        drows[str(m)] = drows.get(str(m), 0) + 1
        dchecks += len(row)
    parity = [x.bit_count() & 1 for x in range(256)]
    lmax, lrows, lchecks = 0, {}, 0
    # Walsh-Hadamard transform for each output mask; integer arithmetic only.
    for b in range(1, 256):
        row = [1 - 2 * parity[b & SBOX[x]] for x in range(256)]
        stride = 1
        while stride < 256:
            for k in range(0, 256, 2 * stride):
                for i in range(k, k + stride):
                    u, v = row[i], row[i + stride]
                    row[i], row[i + stride] = u + v, u - v
            stride *= 2
        assert row[0] == 0 and sum(v*v for v in row) == 65536
        m = max(abs(v) for v in row[1:])
        lmax = max(lmax, m)
        lrows[str(m)] = lrows.get(str(m), 0) + 1
        lchecks += 255
    assert dmax == 4 and lmax == 32
    # Both orientations are MDS over GF(2^8). For the bit-mask adjoint,
    # the trace pairing gives a per-byte invertible coordinate change.
    minors = {}
    for name, mat in [('M', MIX), ('M_transpose', tuple(zip(*MIX)))]:
        values = [determinant([[mat[r][c] for c in cols] for r in rows])
                  for n in range(1, 5)
                  for rows in itertools.combinations(range(4), n)
                  for cols in itertools.combinations(range(4), n)]
        assert len(values) == 69 and all(values)
        minors[name] = {'minors': len(values), 'nonzero': sum(v != 0 for v in values)}
    shifts = (0, 1, 3, 4)
    geometry = {}
    for direction in (-1, 1):
        sets = [[(c + direction*s) % 8 for s in shifts] for c in range(8)]
        assert all(len(set(v)) == 4 for v in sets)
        geometry[str(direction)] = {'distinct_source_or_destination_columns': sets}
    profiles = []
    for bits, name, rounds in [(256,'default',14),(512,'default',21),(256,'extended',22),(512,'extended',30)]:
        q, rem = divmod(rounds,4)
        active = 25*q + (0,1,5,6)[rem]
        profiles.append({'key_bits':bits,'round_profile':name,'rounds':rounds,'four_round_groups':q,'remaining_rounds':rem,'min_active_sboxes':active,'differential_characteristic_probability_upper_power_of_two':-6*active,'linear_trail_absolute_correlation_upper_power_of_two':-3*active,'linear_trail_squared_correlation_upper_power_of_two':-6*active})
    output = {'schema_version':'1.0','status':'author_review','source_commit':'6b9f223b84b0614557d4051892786a0fcdbaa914','reference_sha256':hashlib.sha256((ROOT/'References/reference.py').read_bytes()).hexdigest(),'checks':{'nonzero_input_ddt_entries':dchecks,'ddt_max':dmax,'ddt_row_max_distribution':drows,'nonzero_mask_walsh_entries':lchecks,'walsh_max_abs':lmax,'walsh_row_max_distribution':lrows,'mds':minors,'shiftrows_geometry':geometry},'profiles':profiles,'model':'Conservative wide-trail characteristic bounds. Differential probability is an independent-uniform-round-key/Markov-model characteristic bound; linear is an individual trail contribution bound, not a hull bound. No PRP advantage, full-cipher attack complexity, or unconditional security-bit claim.'}
    print(json.dumps(output,indent=2))

if __name__ == '__main__':
    main()
