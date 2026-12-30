import Std

/-!
QSA-LEAN-01 • QMAC correctness analysis
QSC 58fcb80c538a777565c114372eb74ced3dc500fe, Source/QSC/qmac.c
These model lemmas are scoped below the five registered construction claims.
-/

set_option autoImplicit false
set_option format.width 240

namespace QRCS.QMAC.Model

abbrev Octet := Fin 256
abbrev Bytes := List Octet

/-- Read the first byte as the least significant digit in base 256. -/
def fromLE : Bytes → Nat
  | [] => 0
  | b :: bs => b.val + 256 * fromLE bs

/-- Emit exactly the requested number of little-endian bytes. -/
def toLE : Nat → Nat → Bytes
  | 0, _ => []
  | w + 1, n => ⟨n % 256, Nat.mod_lt n (by decide)⟩ :: toLE w (n / 256)

theorem leWidth (w n : Nat) : (toLE w n).length = w := by
  induction w generalizing n with
  | zero => rfl
  | succ w ih => simp only [toLE, List.length_cons, ih]

theorem readAfterWrite (w n : Nat) (h : n < 256 ^ w) :
    fromLE (toLE w n) = n := by
  induction w generalizing n with
  | zero =>
    rw [Nat.pow_zero] at h
    change 0 = n
    omega
  | succ w ih =>
    rw [Nat.pow_succ] at h
    have small : n / 256 < 256 ^ w := by omega
    simp only [toLE, fromLE, ih _ small]
    exact Nat.mod_add_div n 256

theorem writeAfterRead (m : Bytes) : toLE m.length (fromLE m) = m := by
  induction m with
  | nil => rfl
  | cons b bs ih =>
    have bound := b.isLt
    have lo : (b.val + 256 * fromLE bs) % 256 = b.val := by omega
    have hi : (b.val + 256 * fromLE bs) / 256 = fromLE bs := by omega
    simp only [List.length_cons, fromLE, toLE, hi, ih]
    apply congrArg (fun x : Octet => x :: bs)
    exact Fin.ext lo

theorem readBound (m : Bytes) : fromLE m < 256 ^ m.length := by
  induction m with
  | nil => decide
  | cons b bs ih =>
    have bound := b.isLt
    rw [List.length_cons, Nat.pow_succ, fromLE]
    omega

/-- Pad even when the message ends at a block boundary. -/
def pad (n : Nat) : Bytes := 128 :: List.replicate (31 - n % 32) 0

/-- The high byte of the last block holds the domain marker. -/
def trailer (n : Nat) : Bytes := toLE 8 n ++ (List.replicate 23 0 ++ [1])

def frame (m : Bytes) : Bytes := (m ++ pad m.length) ++ trailer m.length

theorem trailerWidth (n : Nat) : (trailer n).length = 32 := by
  simp [trailer, leWidth]

theorem frameWidth (m : Bytes) :
    (frame m).length = (m.length / 32 + 2) * 32 := by
  simp only [frame, List.length_append, trailerWidth, pad, List.length_cons,
    List.length_replicate]
  omega

/-- The last block recovers the byte count even with leading zero blocks. -/
theorem frameInjective (a b : Bytes) (ha : a.length < 256 ^ 8)
    (hb : b.length < 256 ^ 8) (eq : frame a = frame b) : a = b := by
  unfold frame at eq
  have width : (trailer a.length).length = (trailer b.length).length := by
    rw [trailerWidth, trailerWidth]
  have suffixEq := List.append_inj_right' eq width
  unfold trailer at suffixEq
  have lenBytes := List.append_inj_left' suffixEq rfl
  have lengths := congrArg fromLE lenBytes
  rw [readAfterWrite 8 _ ha, readAfterWrite 8 _ hb] at lengths
  exact List.append_inj_left (List.append_inj_left' eq width) lengths

/-- A buffer models exclusively owned state between successful updates. -/
structure Buffer (A : Type) where
  acc : A
  pending : Bytes
  count : Nat

variable {A : Type}

def initial (zero : A) : Buffer A := ⟨zero, [], 0⟩

/-- The caller provides the field operations and decoding of one block. -/
def horner (add mul : A → A → A) (decode : Bytes → A) (h y : A) (block : Bytes) : A :=
  mul (add y (decode block)) h

def feed (step : A → Bytes → A) (s : Buffer A) (b : Octet) : Buffer A :=
  if (s.pending ++ [b]).length = 32 then
    ⟨step s.acc (s.pending ++ [b]), [], s.count + 1⟩
  else
    ⟨s.acc, s.pending ++ [b], s.count + 1⟩

def update (step : A → Bytes → A) (s : Buffer A) (m : Bytes) : Buffer A :=
  m.foldl (feed step) s

def finish (step : A → Bytes → A) (mask : A → A) (s : Buffer A) : A :=
  mask (update step s (pad s.count ++ trailer s.count)).acc

theorem feedCount (step : A → Bytes → A) (s : Buffer A) (b : Octet) :
    (feed step s b).count = s.count + 1 := by
  unfold feed
  split <;> rfl

theorem feedOccupancy (step : A → Bytes → A) (s : Buffer A) (b : Octet)
    (ok : s.pending.length = s.count % 32) :
    (feed step s b).pending.length = (feed step s b).count % 32 := by
  rw [feedCount]
  unfold feed
  split <;> simp only [List.length_append, List.length_cons, List.length_nil] at * <;> omega

theorem updateCount (step : A → Bytes → A) (s : Buffer A) (m : Bytes) :
    (update step s m).count = s.count + m.length := by
  induction m generalizing s with
  | nil => rfl
  | cons b bs ih =>
    change (update step (feed step s b) bs).count = s.count + (b :: bs).length
    rw [ih, feedCount, List.length_cons]
    omega

theorem updateOccupancy (step : A → Bytes → A) (s : Buffer A) (m : Bytes)
    (ok : s.pending.length = s.count % 32) :
    (update step s m).pending.length = (update step s m).count % 32 := by
  induction m generalizing s with
  | nil => exact ok
  | cons b bs ih => exact ih (feed step s b) (feedOccupancy step s b ok)

theorem finalAlignment (step : A → Bytes → A) (zero : A) (m : Bytes) :
    (update step (initial zero) (frame m)).pending.length = 0 := by
  rw [updateOccupancy step (initial zero) (frame m) (by rfl), updateCount, frameWidth]
  simp [initial]

/-- Chunk boundaries do not change the accumulator, byte count or pending bytes. -/
theorem partitionState (step : A → Bytes → A) (s : Buffer A) (chunks : List Bytes) :
    chunks.foldl (update step) s = update step s chunks.flatten := by
  induction chunks generalizing s with
  | nil => rfl
  | cons c cs ih =>
    rw [List.foldl_cons, List.flatten_cons, ih]
    simp only [update, List.foldl_append]

theorem partitionTag (step : A → Bytes → A) (mask : A → A) (zero : A)
    (chunks : List Bytes) :
    finish step mask (chunks.foldl (update step) (initial zero)) =
      mask (update step (initial zero) (frame chunks.flatten)).acc := by
  rw [partitionState]
  unfold finish
  rw [updateCount]
  simp only [initial, Nat.zero_add, frame, update, List.foldl_append]

theorem emptyFrame : frame [] = (128 :: List.replicate 31 0) ++
    (List.replicate 31 0 ++ [1]) := by
  rfl

end QRCS.QMAC.Model

#print axioms QRCS.QMAC.Model.leWidth
#print axioms QRCS.QMAC.Model.readAfterWrite
#print axioms QRCS.QMAC.Model.writeAfterRead
#print axioms QRCS.QMAC.Model.readBound
#print axioms QRCS.QMAC.Model.trailerWidth
#print axioms QRCS.QMAC.Model.frameWidth
#print axioms QRCS.QMAC.Model.frameInjective
#print axioms QRCS.QMAC.Model.feedCount
#print axioms QRCS.QMAC.Model.feedOccupancy
#print axioms QRCS.QMAC.Model.updateCount
#print axioms QRCS.QMAC.Model.updateOccupancy
#print axioms QRCS.QMAC.Model.finalAlignment
#print axioms QRCS.QMAC.Model.partitionState
#print axioms QRCS.QMAC.Model.partitionTag
#print axioms QRCS.QMAC.Model.emptyFrame
