# TLS 1.3 regression harness

This assurance-only entry point invokes the existing QSCTest TLS regression module and propagates its Boolean result to the executable exit status. It introduces no new TLS test cases and does not modify the legacy test suite, cryptographic source, or repository build configuration.

The standalone CMake target builds the existing 37 numbered test-stage sources and captures their native diagnostics under CTest. The initial workflow uses Release, FULL and BASELINE configurations on Linux and Windows. This is existing functional regression evidence, not independent TLS qualification or a formal protocol proof.

Source baseline: 14d2dc39f796b82a447325c2654658ba543cba12.

Status: prepared; qualification acceptance requires review of actual CI outputs.
