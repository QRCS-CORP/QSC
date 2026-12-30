-- L00-05. The auditor must reject the dependency of the outer theorem.
theorem qsaHole : False := by
  sorry

theorem qsaIncomplete : False := qsaHole
#print axioms qsaIncomplete
