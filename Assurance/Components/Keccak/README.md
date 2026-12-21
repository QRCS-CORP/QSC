# Keccak family — qualification and assurance evidence

[Assurance overview](../../README.md) · [Original archive index](Results/Primary/QSA-01E/archive-index.json) · [Original acceptance manifest](Results/Primary/QSA-01E/summary/manifest.json)

QSC uses a shared Keccak-f[1600] permutation for SHA-3, SHAKE, cSHAKE and KMAC/KMACXOF. The consolidated archive records acceptance of the registered scalar campaign at the exact source revision below. Individual pages expose construction-specific methods, results and primary evidence. The current hosted qualification extends the accepted core execution scope to Linux and Windows native profiles.

**Source:** [`9f152147ba5cec62b443753dad9df3e1886da880`](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880)

| Component | Case executions | Timing | CBMC | BINSEC | Selected lines |
|---|---:|---:|---:|---:|---:|
| [SHA-3 and Keccak-f[1600]](../SHA3/README.md) | 534 | 4 | 4 | 2 | 2477/2480 |
| [SHAKE extendable-output functions](../SHAKE/README.md) | 4,704 | 7 | 7 | 7 | 285/286 |
| [cSHAKE customizable extendable-output functions](../CSHAKE/README.md) | 18,228 | 6 | 6 | 6 | 132/132 |
| [KMAC and KMACXOF message authentication](../KMAC/README.md) | 11,092 | 8 | 8 | 8 | 336/339 |

The archived campaign records 34,558 case executions, 59 named groups per build, 25 timing targets, 25 CBMC targets and 23 BINSEC targets, excluding verification controls where applicable. These counts have distinct units.

## Qualification summary

The corrected hosted campaign completed 10/10 core profiles and 1,357/1,357 named group executions. The original scalar campaign retains 34,558 deterministic case executions. Historical and current measurements retain separate source identities and units.

## 1. Technology and implementation

Keccak-f[1600] underlies SHA-3, SHAKE, cSHAKE and KMAC/KMACXOF; individual constructions have distinct framing and reference contracts.

## 2. Test methodology and acceptance criteria

Independent digest, XOF and MAC references, scalar and applicable vector paths, instrumentation, coverage, timing and selected bounded/relational verification.

The four component reports linked above identify construction-specific harnesses, tools, settings and criteria.

## 3. Execution environment

The historical GCC 14.2.0 Linux x86-64 scalar and current Linux GCC/Clang and Windows MSVC campaigns retain separate profiles and coverage denominators.

## 4. Results by discipline

Corrected hosted checkout: [`867b83da22e208113b409a0ec67adbc2f5f97fdf`](https://github.com/QRCS-CORP/QSC/commit/867b83da22e208113b409a0ec67adbc2f5f97fdf). Corrected workflow [50665139699](https://github.com/QRCS-CORP/QSC/actions/runs/50665139699): 10/10 core profiles, all 1,357 named group executions passed (590 release, 590 sanitizer, 177 coverage).

| Component | Historical registered deterministic subcases | Corrected hosted named groups | Disposition |
|---|---:|---:|---|
| [SHA-3 and Keccak-f[1600]](../SHA3/README.md) | 534 | 276/276 | Accepted in qualified scope |
| [SHAKE extendable-output functions](../SHAKE/README.md) | 4,704 | 414/414 | Accepted in qualified scope |
| [cSHAKE customizable extendable-output functions](../CSHAKE/README.md) | 18,228 | 207/207 | Accepted in qualified scope |
| [KMAC and KMACXOF message authentication](../KMAC/README.md) | 11,092 | 460/460 | Accepted in qualified scope |
| **Total** | **34,558** | **1,357/1,357** | **Accepted in qualified scope** |

The ten accepted core profiles comprise Linux GCC and Clang x86-64 AVX2/AVX512, Linux Clang x86-64 baseline, Linux GCC and Clang ARM64 NEON, and Windows MSVC x86-64 baseline/AVX2/AVX512. Historical GCC 14.2 scalar evidence is retained. Linux uses ASan/UBSan with leak detection; MSVC uses ASan. GCC native coverage is reported separately by compiled inventory.

| Shared compiled inventory | Functions | Lines | Branch observations |
|---|---:|---:|---:|
| historical GCC scalar | 61/61 (100.00%) | 3,266/3,273 (99.79%) | 828/1,464 (56.56%) |
| hosted GCC AVX2 | 69/69 (100.00%) | 3,727/3,735 (99.79%) | 922/1,584 (58.21%) |
| hosted GCC AVX512 | 76/76 (100.00%) | 4,351/4,360 (99.79%) | 1,032/1,736 (59.45%) |
| hosted GCC ARM64 NEON | 69/69 (100.00%) | 3,542/3,549 (99.80%) | 851/1,488 (57.19%) |

Historical statistical timing, static analysis and scoped CBMC/BINSEC evidence is retained. Optional hosted GCC unrolled and GCC/Clang ARM-SHA3 configurations were not dispatched; GCC unrolled passed locally. Three Visual Studio configuration audits compiled successfully, but their compiler logs did not establish the advertised accelerated architecture settings. Nine core CMake integration builds passed their registered smoke checks. Native timing and broader formal/binary verification, full branch feasibility disposition and dedicated fuzz qualification remain separate obligations. The qualified configuration and claim scope govern inheritance, not the family name alone.

## 5. Technical assessment

The core results support the accepted implementation scope while historical scalar evidence retains its original analytical scope. The current analytical disposition and remaining obligations are recorded in the supplemental acceptance register.

## 6. Evidence and reproduction

The original QSA-01E archive is preserved in its original member layout under `Results/Primary/QSA-01E/`. It contains original campaign ZIPs, raw logs, result records, exact reproduction snapshots, timing traces and binaries. Its complete original SHA-256 manifest has been verified. To preserve GitHub-compatible file sizes, this delivery splits the consolidated archive into its original members without modifying those member contents.

[Original manifest](Results/Primary/QSA-01E/SHA256SUMS) · [Original claims](Results/Primary/QSA-01E/claims.json) · [Archive index](Results/Primary/QSA-01E/archive-index.json)

The archive identifies GCC 14.2.0, Linux x86-64 scalar as its accepted scope. The original scalar scope remains accepted within its recorded environment.

[Supplemental evidence and original ZIPs](Results/Supplemental/README.md) · [Archive index](Results/Supplemental/archive-index.json) · [Final acceptance register](Results/Supplemental/Records/KECCAK-FINAL-06-consolidated-register.json) · [Supplemental SHA-256 manifest](Results/Supplemental/SHA256SUMS)

All 29 hosted original archives and local evidence are retained, and 207 originally omitted historical Keccak paths are restored against the original legacy SHA-256 identities. Historical exhibits and original manifests are unchanged. The current analytical disposition supersedes pending publication language without rewriting historical tool observations.

[Global integrity manifest](../../SHA256SUMS).
