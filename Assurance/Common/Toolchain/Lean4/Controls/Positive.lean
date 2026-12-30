import Mathlib.Data.Nat.Prime.Basic
import VCVio.OracleComp.ProbComp.Basic

/- QSA-LEAN-00. Synthetic controls only. No QSC construction is instantiated. -/
set_option autoImplicit false
set_option format.width 240

open OracleComp

/-- The core arithmetic tactic closes a universally quantified bound. -/
theorem qsaArithmetic (n m : Nat) (h : n ≤ m) : n + 1 ≤ m + 1 := by
  omega

/-- The pinned Mathlib primality declaration is available. -/
theorem qsaPrime : Nat.Prime 2 := Nat.prime_two

/-- Every value in the finite sampling type is in the support of VCVio's sampler. -/
theorem qsaSampler (n : Nat) :
    support (ProbComp.uniformFin n) = Set.univ :=
  ProbComp.support_uniformFin n

#print axioms qsaArithmetic
#print axioms qsaPrime
#print axioms qsaSampler
