-- L00-06. An extra axiom must fail the audit even without a placeholder.
axiom qsaForeign : False
theorem qsaThrough : False := qsaForeign
theorem qsaDependent : False := qsaThrough
#print axioms qsaDependent
