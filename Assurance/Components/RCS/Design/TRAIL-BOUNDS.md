# RCS profile-specific trail bounds

This is the retained author-review supplement. The mathematical material below has its original scope and contributes no additional native execution.

[Implementation results](../../../../Assurance-Reports/Components/RCS.md) · [Model evidence](../../../../Assurance-Reports/Lean4/RCS.md) · [Original document](https://github.com/QRCS-CORP/QSC/blob/6d9730a3d47d14160602e0859dba90ae35f0c2db/Assurance/Components/RCS/Design/TRAIL-BOUNDS.md)

**Disposition: material mathematical supplement for author review.** Original RCS design, specification and formal analysis: John G. Underhill. Source baseline `6b9f223b84b0614557d4051892786a0fcdbaa914`; independent reference `References/reference.py` at the consolidated assurance revision `1c1ec1242e9d82b0bfb399e859e388c0bfa2e985`. This review does not revise the existing paper or grant final design acceptance.

## Source and evidence

The source `Source/QSC/rcs.h` identifies the 14/21 default and 22/30 extended round counts. The independent reference uses a 4-by-8 byte state, shifts (0,1,3,4), the Rijndael S-box, the 4-by-4 Rijndael MixColumns matrix and an omitted MixColumns in the final round. The reference implementation was compared with all 26 recorded implementation profiles. The retained `RCS-P01-*` and `RCS-P03-MDS` records establish its permutation geometry. The historical formal paper (artifact `16636148242`, `rcs_formal.pdf`, SHA-256 `cc436680b0cb4b20a6eab9298593823ec39bd8feb032796a20a7fb51d8ee776c`) discusses the cryptanalytic margins in Sections 7.1, 7.2 and 7.4, but its historical parameter descriptions are not substituted for the current source.

New exact integer computations: `Proofs/trail_bounds.py` and `trail-bounds.json`. The script enumerates the nonzero-input DDT rows, nonzero input/output mask Walsh coefficients, transpose MDS property and distinct ShiftRows column positions. All checks executed successfully. No production cipher, previous qualification campaign or solver workload was rerun.

## Algebraic argument

Let A_i be the number of active S-box positions in round i of a nontrivial differential characteristic or nonzero linear trail contribution. Let C_i be the number of active columns immediately after the row shift and before the column mixing layer in round i. Activity means nonzero byte difference or nonzero byte mask. The S-box bijection preserves activity in a nonzero differential transition; a nonzero linear contribution also cannot have exactly one of its input or output masks zero. XOR with a round key does not change the differential activity or the absolute value of a linear trail contribution.

The MDS branch number of 5 implies A_i + A_(i+1) >= 5 C_i for every adjacent pair of substitution layers joined by the column mixing layer. Take any four consecutive substitution layers and an active column at the input of the second MixColumns. Its input active bytes originate in distinct columns of the first MixColumns output (the four row offsets are distinct modulo eight); hence its input weight is at most C_1. Its output active bytes are directed by the next row shift into distinct columns of the third MixColumns input; hence its output weight is at most C_3. The branch-number inequality for that column gives C_1 + C_3 >= 5. The two adjacent-pair inequalities then give A_1 + A_2 + A_3 + A_4 >= 25. The argument needs no MixColumns after the fourth substitution layer and therefore applies to groups ending in the final round.

For linear masks in a per-byte trace pairing, forward mask propagation through the linear layer uses the same row permutation and the inverse transpose of the column matrix. The transpose has branch number 5 (all square minors nonzero); its inverse has the same branch number, since the defining minimum is symmetric under exchanging input and output. An invertible per-byte change from the trace pairing to the bit-dot-product representation preserves byte activity. Thus the same four-layer argument applies to nonzero linear trails. This is a conservative bound, not a claim of optimality.

Partition R substitution layers into floor(R/4) groups of four. A residual pair contributes at least five active positions and a residual single layer at least one. A residual group of three contributes at least six using a pair and a single. The resulting bound is L(R) = 25 floor(R/4) + f(R mod 4), where f=(0,1,5,6).

The exact DDT computation gives maximum nontrivial count 4/256 = 2^-6 for all 255 nonzero input differences. The exact Walsh computation gives maximum nontrivial absolute coefficient 32/256 = 2^-3 for all 255 nonzero output masks. The characteristic probability product bound applies in the independent-uniform-round-key (Markov) model, which is a hybrid assumption about the derived round keys, not a per-fixed-master-key differential theorem. The absolute linear trail contribution product bound is algebraic; its square is a single-trail squared correlation bound, not a hull bound. Summing many compatible characteristics or trails requires additional arguments.

| Profile | Rounds | L(R) | Differential characteristic upper bound | Absolute linear trail contribution upper bound | Squared linear trail contribution upper bound |
|---|---:|---:|---:|---:|---:|
| RCS-256 default | 14 | 80 | 2^-480 | 2^-240 | 2^-480 |
| RCS-512 default | 21 | 126 | 2^-756 | 2^-378 | 2^-756 |
| RCS-256 extended | 22 | 130 | 2^-780 | 2^-390 | 2^-780 |
| RCS-512 extended | 30 | 180 | 2^-1080 | 2^-540 | 2^-1080 |

## Assessment and limits

The active-substitution and per-trail bounds are strong positive evidence for the diffusion and nonlinearity of all four profiles. They do not bound aggregate differential probability, linear hulls, impossible differential, integral, boomerang, algebraic, related-key, quantum-query or generic key-recovery advantage. The historical paper's claims regarding the classical Rijndael schedule do not by themselves establish related-key security for a secret-input cSHAKE schedule. No absolute PRP advantage or effective security-bit figure is assigned from the trail counts. The 256-bit block-domain switching term is treated separately in the construction argument. Further attack-class-specific work is required if the intended claim includes those quantitative bounds; this supplement is not a declaration that those obligations were fully discharged.
