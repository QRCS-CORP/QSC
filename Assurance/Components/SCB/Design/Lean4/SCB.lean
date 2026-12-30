import Std

/-!
SCB, QSA-LEAN-02. Auxiliary mathematical claims for SCB-02 and SCB-03.
Natural numbers count bytes and logical lines. No allocation or C execution is modeled.
The reference source is QSC 58fcb80c538a777565c114372eb74ced3dc500fe.
-/

set_option autoImplicit false
namespace QRCS.SCB.Model

/-- Number of bytes in the generation workspace for m MiB. -/
def workspace (m : Nat) : Nat := m * 1048576

/-- Number of 64-byte lines, arranged as 4096 rows and 4m lanes. -/
def lineCount (m : Nat) : Nat := 4096 * (4 * m)

/-- Changing the major dimension of a rectangular array. -/
def transposeIndex (rows lanes i : Nat) : Nat :=
  i / lanes + rows * (i % lanes)

/-- The scatter map takes only the public memory cost and position. -/
def scatter (m i : Nat) : Nat := transposeIndex 4096 (4 * m) i

/-- The inverse traversal reads a column-major position in row-major order. -/
def unscatter (m j : Nat) : Nat := transposeIndex (4 * m) 4096 j

/-- The computed line count uses all and only the allocated bytes. -/
theorem lineAccounting (m : Nat) :
    64 * lineCount m = workspace m ∧ workspace m / 64 = lineCount m := by
  unfold workspace lineCount
  omega

/-- Rectangular transposition stays in the flattened array. -/
theorem transposeRange (r k i : Nat) (hk : 0 < k) (hi : i < r * k) :
    transposeIndex r k i < r * k := by
  have hr : i / k < r := (Nat.div_lt_iff_lt_mul hk).2 hi
  have hl : (i % k).succ ≤ k := Nat.mod_lt i hk
  have bound := Nat.mul_le_mul_left r hl
  rw [Nat.mul_succ] at bound
  unfold transposeIndex
  calc
    i / k + r * (i % k) < r + r * (i % k) := Nat.add_lt_add_right hr _
    _ = r * (i % k) + r := Nat.add_comm _ _
    _ ≤ r * k := bound

/-- Transposition followed by the opposite transposition recovers the input. -/
theorem transposeInverse (r k i : Nat) (hr : 0 < r) (hk : 0 < k)
    (hi : i < r * k) :
    transposeIndex k r (transposeIndex r k i) = i := by
  have hq : i / k < r := (Nat.div_lt_iff_lt_mul hk).2 hi
  unfold transposeIndex
  rw [Nat.add_mul_mod_self_left, Nat.add_mul_div_left _ _ hr,
      Nat.mod_eq_of_lt hq, Nat.div_eq_of_lt hq, Nat.zero_add, Nat.mod_add_div]

/-- Two bounded inverse laws give bijectivity for each positive MiB count. -/
theorem scatterInverseLaws (m : Nat) (hm : 0 < m) :
    (∀ i : Nat, i < lineCount m →
      scatter m i < lineCount m ∧ unscatter m (scatter m i) = i) ∧
    (∀ j : Nat, j < lineCount m →
      unscatter m j < lineCount m ∧ scatter m (unscatter m j) = j) := by
  have hk : 0 < 4 * m := by omega
  have hr : 0 < (4096 : Nat) := by decide
  constructor
  · intro i hi
    exact ⟨transposeRange 4096 (4 * m) i hk hi, transposeInverse 4096 (4 * m) i hr hk hi⟩
  · intro j hj
    have he : lineCount m = 4 * m * 4096 := Nat.mul_comm 4096 (4 * m)
    rw [he] at hj
    constructor
    · rw [he]
      exact transposeRange (4 * m) 4096 j hr hj
    · exact transposeInverse (4 * m) 4096 j hk hr hj

/-- Every byte offset within a copied line is strictly below the buffer length. -/
theorem writeWithinWorkspace (m i off : Nat) (hm : 0 < m) (hi : i < lineCount m)
    (hoff : off < 64) : 64 * scatter m i + off < workspace m := by
  have hb := ((scatterInverseLaws m hm).1 i hi).1
  have hc := (lineAccounting m).1
  omega

/-- Count full-buffer absorptions after n completed line copies. -/
def absorptions : Nat → Nat
  | 0 => 0
  | n + 1 => absorptions n + (if (n + 1) % 4096 = 0 then 1 else 0)

/-- Derive the checkpoint count from the condition in scb_fill_memory. -/
theorem countedAbsorptions (n : Nat) : absorptions n = n / 4096 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [absorptions, ih]
    split
    next h => exact (Nat.succ_div_of_mod_eq_zero h).symm
    next h => rw [Nat.add_zero, Nat.succ_div_of_mod_ne_zero h]

/-- Each absorption processes the full workspace, repeated across c iterations. -/
theorem fullBufferBytes (m c : Nat) :
    c * absorptions (lineCount m) * workspace m = c * (4 * m) * workspace m := by
  have h : absorptions (lineCount m) = 4 * m := by
    rw [countedAbsorptions]
    exact Nat.mul_div_cancel_left (4 * m) (by decide : 0 < (4096 : Nat))
  rw [h]

/-- Each line contributes the position and the index as two eight-byte fields. -/
theorem indexTranscriptBytes (m : Nat) :
    lineCount m * (8 + 8) = 16 * lineCount m := by
  omega

/-- Peak live allocations when the buffer and the index table coexist. -/
theorem liveBuffers (m : Nat) :
    workspace m + lineCount m * 4 = 1114112 * m ∧
    workspace m + lineCount m * 8 = 1179648 * m := by
  unfold workspace lineCount
  omega

end QRCS.SCB.Model

#print axioms QRCS.SCB.Model.lineAccounting
#print axioms QRCS.SCB.Model.transposeRange
#print axioms QRCS.SCB.Model.transposeInverse
#print axioms QRCS.SCB.Model.scatterInverseLaws
#print axioms QRCS.SCB.Model.writeWithinWorkspace
#print axioms QRCS.SCB.Model.countedAbsorptions
#print axioms QRCS.SCB.Model.fullBufferBytes
#print axioms QRCS.SCB.Model.indexTranscriptBytes
#print axioms QRCS.SCB.Model.liveBuffers
