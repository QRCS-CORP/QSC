import Std

/-!
QSA-LEAN-03. RCS model lemmas for the four authenticated profiles at
QSC 58fcb80c538a777565c114372eb74ced3dc500fe. Byte and column substitutions
are parameters of the structural inverse proof. No native backend is modeled.
-/

set_option autoImplicit false
set_option format.width 240

namespace QRCS.RCS.Model

inductive Profile where
  | r256 | r256extended | r512 | r512extended
  deriving DecidableEq

def rounds : Profile → Nat
  | .r256 => 14
  | .r256extended => 22
  | .r512 => 21
  | .r512extended => 30

def keyBytes : Profile → Nat
  | .r256 | .r256extended => 32
  | .r512 | .r512extended => 64

def rate (p : Profile) : Nat := if keyBytes p = 32 then 136 else 72

def expanded (p : Profile) : Nat := 32 * (rounds p + 1)

/-- The MAC key starts at the next complete squeeze block. -/
def macOffset (p : Profile) : Nat :=
  ((expanded p + rate p - 1) / rate p) * rate p

def spec : Profile → Nat × Nat × Nat
  | .r256 => (480, 544, 32)
  | .r256extended => (736, 816, 32)
  | .r512 => (704, 720, 64)
  | .r512extended => (992, 1008, 64)

theorem profileLayout (p : Profile) :
    (expanded p, macOffset p, keyBytes p) = spec p ∧
    expanded p ≤ macOffset p ∧ macOffset p < expanded p + rate p ∧
    macOffset p % rate p = 0 ∧ keyBytes p ≤ rate p := by
  cases p <;> decide

theorem disjointSlices (p : Profile) (i j : Nat) (hi : i < expanded p)
    (hj : j < keyBytes p) :
    i < macOffset p + j ∧ macOffset p + j < macOffset p + rate p := by
  have h₁ := (profileLayout p).2.1
  have h₂ := (profileLayout p).2.2.2.2
  omega

abbrev Byte := BitVec 8
abbrev Block := Fin 32 → Byte
abbrev State := Fin 8 → Fin 4 → Byte

def unpack (b : Block) : State := fun c r => b ⟨4 * c.val + r.val, by omega⟩
def pack (s : State) : Block := fun i => s ⟨i.val / 4, by omega⟩ ⟨i.val % 4, by omega⟩

theorem packUnpack (b : Block) : pack (unpack b) = b := by
  funext i
  apply congrArg b
  apply Fin.ext
  change 4 * (i.val / 4) + i.val % 4 = i.val
  omega

theorem unpackPack (s : State) : unpack (pack s) = s := by
  funext c r
  simp only [pack, unpack]
  have a : (⟨(4 * c.val + r.val) / 4, by omega⟩ : Fin 8) = c := by
    apply Fin.ext
    dsimp
    omega
  have b : (⟨(4 * c.val + r.val) % 4, by omega⟩ : Fin 4) = r := by
    apply Fin.ext
    dsimp
    omega
  rw [a, b]

def distance (r : Fin 4) : Nat :=
  match r.val with
  | 0 => 0
  | 1 => 1
  | 2 => 3
  | _ => 4

def rot (c : Fin 8) (k : Nat) : Fin 8 := ⟨(c.val + k) % 8, by omega⟩
def shift (s : State) : State := fun c r => s (rot c (distance r)) r
def unshift (s : State) : State := fun c r => s (rot c (8 - distance r)) r

theorem undoShift (s : State) : unshift (shift s) = s ∧ shift (unshift s) = s := by
  constructor <;> funext c r <;> unfold shift unshift <;>
    apply congrArg (fun x => s x r) <;> apply Fin.ext <;>
    simp only [rot, distance] <;> split <;> omega

def addKey (k s : State) : State := fun c r => s c r ^^^ k c r

theorem addKeyTwice (k s : State) : addKey k (addKey k s) = s := by
  funext c r
  simp only [addKey, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Explicit two-sided laws for a reversible layer. -/
structure Layer where
  f : State → State
  g : State → State
  gf : ∀ s, g (f s) = s
  fg : ∀ s, f (g s) = s

def thenLayer (a b : Layer) : Layer where
  f s := b.f (a.f s)
  g s := a.g (b.g s)
  gf s := by rw [b.gf, a.gf]
  fg s := by rw [a.fg, b.fg]

def rowLayer : Layer := ⟨shift, unshift, fun s => (undoShift s).1, fun s => (undoShift s).2⟩
def xorLayer (k : State) : Layer := ⟨addKey k, addKey k, addKeyTwice k, addKeyTwice k⟩

/-- Key zero whitens the input. Interior rounds include the column layer. -/
def interior (sub mix : Layer) (keys : Nat → State) : Nat → Layer
  | 0 => xorLayer (keys 0)
  | n + 1 => thenLayer (interior sub mix keys n)
      (thenLayer sub (thenLayer rowLayer (thenLayer mix (xorLayer (keys (n + 1))))))

/-- The final round omits the column layer. -/
def cipher (p : Profile) (sub mix : Layer) (keys : Nat → State) : Layer :=
  thenLayer (interior sub mix keys (rounds p - 1))
    (thenLayer sub (thenLayer rowLayer (xorLayer (keys (rounds p)))))

theorem inverseComposition (p : Profile) (sub mix : Layer) (keys : Nat → State) (b : Block) :
    let l := cipher p sub mix keys
    let enc := fun x => pack (l.f (unpack x))
    let dec := fun x => pack (l.g (unpack x))
    dec (enc b) = b ∧ enc (dec b) = b := by
  simp only [unpackPack, Layer.gf, Layer.fg, packUnpack, and_self]

/-- Every nonempty tail consumes an entire counter value. -/
def blocks (n : Nat) : Nat := n / 32 + if n % 32 = 0 then 0 else 1

theorem ceilingBlocks (n : Nat) : blocks n = (n + 31) / 32 ∧ blocks n ≤ n := by
  unfold blocks
  split <;> omega

def advance (start : Nat) (chunks : List Nat) : Nat :=
  chunks.foldl (fun ctr n => ctr + blocks n) start

theorem chunkCounter (start : Nat) (chunks : List Nat) :
    advance start chunks = start + (chunks.map blocks).sum := by
  induction chunks generalizing start with
  | nil => simp [advance]
  | cons n ns ih =>
    change advance (start + blocks n) ns = _
    rw [ih]
    simp [Nat.add_assoc]

/-- The high 192-bit part is maximal precisely when all three high limbs are maximal. -/
def accepts (hi lo n : Nat) : Prop :=
  hi ≠ 2^192 - 1 ∨ blocks n ≤ 2^64 - 1 - lo

theorem counterGuard (hi lo n : Nat) (hh : hi < 2^192) (hl : lo < 2^64) (hn : n < 2^64) :
    accepts hi lo n ↔ hi * 2^64 + lo + blocks n < 2^256 := by
  have h := (ceilingBlocks n).2
  unfold accepts
  omega

theorem suffixGuard (total n : Nat) :
    (total + 1 ≤ 2^64 - 1 - 40 ∧ n ≤ 2^64 - 1 - 40 - (total + 1)) ↔
      total + n + 41 < 2^64 := by omega

theorem tagCapacity (p : Profile) (max n : Nat) (h : 64 ≤ max) :
    (n ≤ max - keyBytes p) ↔ n + keyBytes p ≤ max := by
  cases p <;> simp only [keyBytes] <;> omega

def applyPad {n : Nat} (pad data : Fin n → Byte) : Fin n → Byte := fun i => data i ^^^ pad i

theorem xorRecovery {n : Nat} (pad data : Fin n → Byte) :
    applyPad pad (applyPad pad data) = data := by
  funext i
  simp only [applyPad, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Model the caller's quarantine separately from the native API. -/
inductive Release (S : Type) where
  | pending (state : S) (held : List Byte)
  | authenticated (state : S) (out : List Byte)
  | disposed

def checkpoint {S : Type} (retained : S) (held now : List Byte)
    (expected received : List Byte) : Release S :=
  if expected = received then .authenticated retained (held ++ now) else .disposed

theorem checkpointLaws {S : Type} (s : S) (held now a b : List Byte) :
    checkpoint s held now a a = .authenticated s (held ++ now) ∧
    (a ≠ b → checkpoint s held now a b = .disposed) := by
  constructor
  · simp [checkpoint]
  · intro h
    simp [checkpoint, h]

end QRCS.RCS.Model

#print axioms QRCS.RCS.Model.profileLayout
#print axioms QRCS.RCS.Model.disjointSlices
#print axioms QRCS.RCS.Model.packUnpack
#print axioms QRCS.RCS.Model.unpackPack
#print axioms QRCS.RCS.Model.undoShift
#print axioms QRCS.RCS.Model.addKeyTwice
#print axioms QRCS.RCS.Model.inverseComposition
#print axioms QRCS.RCS.Model.ceilingBlocks
#print axioms QRCS.RCS.Model.chunkCounter
#print axioms QRCS.RCS.Model.counterGuard
#print axioms QRCS.RCS.Model.suffixGuard
#print axioms QRCS.RCS.Model.tagCapacity
#print axioms QRCS.RCS.Model.xorRecovery
#print axioms QRCS.RCS.Model.checkpointLaws
