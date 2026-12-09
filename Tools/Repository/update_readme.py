#!/usr/bin/env python3
"""Update the existing QSC public README locally, preserving its badges and unrelated sections."""
from pathlib import Path
import argparse
import re
import sys


def update(text: str) -> str:
    """Apply the December repository split to the known public README structure."""
    marker = '<!-- qsc-repository-consolidation-20261209 -->'
    if marker in text:
        return text
    badges = re.findall(r'^\[!\[.*$', text, re.M)
    if not badges:
        raise ValueError('Existing public badges missing: use the original complete QSC README')
    for anchor in ('## Documentation\n', '## Release 1.4.0.0\n', '## Projects\n',
                   '## Commercial SDK and Language Wrappers\n', '#### Key Encapsulation and Key Agreement\n',
                   '## Compilation\n', '## License\n'):
        if text.count(anchor) != 1:
            raise ValueError('Unexpected README layout: ' + anchor.strip())
    def insert(anchor, addition):
        nonlocal text
        text = text.replace(anchor, anchor + '\n' + addition + '\n', 1)
    text = text.replace('C%20%28C11%20build%29', 'C%20%28C17%20build%29')
    text = text.replace('C11 CMake build baseline', 'C17 CMake build baseline').replace('C11 CMake baseline', 'C17 CMake baseline')
    text = text.replace('1.4.0.0 · November 2026', '1.4.0.0 · December 2026 source update')
    text = text.replace('Falcon, Classic McEliece and HQC;','Falcon, Classic McEliece, HQC and FrodoKEM-SHAKE (640, 976 and 1344);')
    text = text.replace('C++, C#, Rust, Python, and selected OpenSSL-compatible integration wrappers','C++, C#, Rust, Python, Go, Java, and OpenSSL integration wrappers')
    text = text.replace('https://qrcs-corp.github.io/QSC/pdf/qsc_specification.pdf','https://www.qrcscorp.ca/documents/qsc_specification.pdf')
    text = text.replace('https://qrcs-corp.github.io/QSC/pdf/qsc_summary.pdf','https://www.qrcscorp.ca/documents/qsc_summary.pdf')
    # Preserve historical qualification links and public component literature.
    row = '| [QSC Integration Guide](https://www.qrcscorp.ca/documents/qsc_integration.pdf) | Native integration and deployment guidance |\n'
    text = re.sub(r'(?m)^(\| \[QSC Summary Document\].*\n)',lambda m:m.group(1)+row,text,count=1)
    insert('## Release 1.4.0.0\n', marker + '''\n### December 2026 library and distribution update\n\nThe native library includes FrodoKEM-SHAKE at the 640, 976 and 1344 parameter sets, with explicit parameter interfaces and portable and selected SIMD implementations. The library retains all six SHAKE SLH-DSA profiles defined by FIPS 205; the established `qsc_sphincsplus_*` compatibility interface names are retained. The X.509 layer includes SLH-DSA certificate profile coverage. Native QSCTest includes FrodoKEM and SLH-DSA qualification alongside the existing regression suites.\n\nThe public repository contains the native library, QSCTest, ACVP, CAVP, supporting platform adapters and public reference material. Commercial C examples, ABI, C++, C#, Python, Rust, Go, Java and OpenSSL integration projects are maintained together in the separately licensed QSCSDK repository. The November ACVTS Demo evidence remains tied to its tested source; this update does not assert new NIST sessions or certification. The December source update uses the existing version coordinate pending formal release approval.\n''')
    insert('## Projects\n','''The public checkout contains four source projects under `Source/`: `QSC`, `QSCTest`, `ACVP` and `CAVP`. ACVP supports offline replay and separately authorized NIST Demo workflow sessions. Commercial SDK implementations are not included in this checkout.''')
    insert('## Commercial SDK and Language Wrappers\n','''The private commercial repository is [QSCSDK](https://github.com/QRCS-CORP/QSCSDK), available only to authorized users. It contains the C integration examples and workbench, QSCABI, QSCCPP, QSCCS, QSCPY, QSCSRS, QSCGO, QSCJAVA and QSCOSSL projects, with version-matched native source, test resources and PDF documentation. The private repository's release gates include wrapper/ABI contract consistency, platform tests and commercial distribution approval. Existing public wrapper specifications remain reference literature; they do not provide source access.''')
    # Retain existing table and add Go/Java after the OpenSSL row.
    text = re.sub(r'(?m)^(\| \*\*QSCOSSL\*\*.*\n)',lambda m:m.group(1)+'| **QSCGO** | Go/cgo integration with native QSCABI. | Commercial SDK documentation |\n| **QSCJAVA** | Java/JNI integration with native QSCABI. | Commercial SDK documentation |\n',text,count=1)
    # Insert Frodo into the existing KEM table, without changing its other entries.
    start=text.index('#### Key Encapsulation and Key Agreement\n'); end=text.index('#### Digital Signature Schemes\n',start)
    part=text[start:end]; pos=part.rfind('\n|')
    if pos<0: raise ValueError('KEM table missing')
    last=part.find('\n',pos+1)
    if last<0:last=len(part)
    # Match actual table column count (three columns in published README).
    part=part[:last]+'\n| **FrodoKEM-SHAKE** | Unstructured-lattice KEM; 640, 976 and 1344 SHAKE profiles | Additional post-quantum KEM family |'+part[last:]
    text=text[:start]+part+text[end:]
    text=text.replace('SLH-DSA (SPHINCS+)', 'SLH-DSA').replace('**SLH-DSA** (SPHINCS+)', '**SLH-DSA**')
    text=text.replace('Source/QSC/CMakeLists.txt','Source/CMakeLists.txt').replace('Source/QSC/cmake/','Source/cmake/').replace('Source/QSC/CMakePresets.json','Source/CMakePresets.json').replace('cmake -S Source/QSC ','cmake -S Source ')
    text=text.replace('cmake_minimum_required(VERSION 3.15)','cmake_minimum_required(VERSION 3.21)').replace('3.15 or newer','3.21 or newer')
    text=text.replace('`-DQSC_PROFILE=<profile>` | Modular integration | Select the named source/feature profile; `FULL` is the baseline example. Not supported by the legacy root build.','`-DQSC_PROFILE=<profile>` | Root and Source builds | Select the named source/feature profile; `FULL` is the baseline example.')
    text=text.replace('The currently published, whole-library C11 build. It exposes `BUILD_SHARED_LIBS`, `QSC_ENABLE_TESTS`, `QSC_ENABLE_QSCTEST`, and `QSC_STRICT_WARNINGS`, but **not** `QSC_PROFILE`. Its library target is `qsc` (alias `qsc::qsc`).','The repository entry point delegates to `Source/CMakeLists.txt`, preserving the full native source manifest and profile controls. `QSC_ENABLE_TESTS` enables CTest smoke testing; `QSC_ENABLE_QSCTEST` builds the complete interactive console. Targets `QSC::QSC` and `qsc::qsc` are available in the build tree.')
    text=re.sub(r'(?m)^\*\*Modular build prerequisite:\*\*.*$', '**Modular build prerequisite:** `Source/CMakeLists.txt` and `Source/cmake/` are included in this repository. The root entry point delegates to this integration; `QSC_PROFILE` selects the native source profile.',text,count=1)
    text=text.replace('after the modular CMake integration has been installed','using the included modular integration').replace('Run from `Source/QSC/`','Run from `Source/`')
    text=text.replace('The repository-root commands above for a checkout without that integration.','The repository-root commands above use the same integration.')
    text=text.replace('`-DQSC_STRICT_WARNINGS=ON` or `OFF` | Root build | Enable or disable the root build\'s strict-warning option.','`-DQSC_CPU_TARGET=BASELINE`, `AVX`, `AVX2` or `AVX512` | Root and Source builds | Select a matching compiler ISA for the library and consumers.')
    text=text.replace('Include the optional `tests/` CMake project if it exists.','Enable native CTest smoke testing.')
    text=text.replace('Run the resulting QSCTest executable from the build output directory.', 'Run the resulting QSCTest executable with `Source/QSCTest/` as the working directory so its vector paths resolve. For unattended smoke testing add `-DQSC_ENABLE_TESTS=ON` and run `ctest --test-dir build/qsc --output-on-failure`. The interactive QSCTest console is not registered as an unattended test.')
    text=text.replace('QSC supports a repository-root build and a separately supplied modular integration:', 'QSC supports a repository-root build and the included modular integration:')
    text=text.replace('Repository-root CMake build plus separately supplied modular integration', 'Repository-root CMake build with included modular integration')
    text=text.replace('The modular CMake integration under `Source/QSC/`', 'The modular CMake integration under `Source/`')
    text=text.replace('Core and expanded application profiles are supplied in versioned integration packages.', 'Core and expanded application profiles are supplied by the included source inventory.')
    text=text.replace('`QSCRS`', '`QSCSRS`').replace('| **QSCRS** |', '| **QSCSRS** |')
    text=text.replace('$(SolutionDir)..\\QSC\\QSC','$(SolutionDir)QSC')
    insert('## Compilation\n','''### Public offline qualification\n\n```sh\ncmake -S Source/ACVP -B build/acvp -DCMAKE_BUILD_TYPE=Release\ncmake --build build/acvp --parallel 4\npython -m unittest discover -s Source/ACVP/tests -v\n```\n\nThe ACVP build defaults to the workflow-pinned dependency checkout when present; otherwise it uses this repository's `Source/` tree. Use `-DQSC_ROOT` to select an explicit source root. The existing ACVP workflows and credentials are retained; do not trigger new network sessions automatically.\n''')
    final_badges=re.findall(r'^\[!\[.*$',text,re.M)
    if final_badges != [x.replace('C%20%28C11%20build%29','C%20%28C17%20build%29') for x in badges]:
        raise ValueError('Badge preservation failed')
    return text


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('readme',type=Path)
    parser.add_argument('--check',action='store_true',help='Preview without changing the local file')
    args=parser.parse_args()
    try:
        old=args.readme.read_text(encoding='utf-8-sig'); new=update(old)
        if args.check: sys.stdout.write(new)
        elif new!=old:
            args.readme.with_suffix('.md.before-repository-split').write_text(old,encoding='utf-8')
            args.readme.write_text(new,encoding='utf-8')
        return 0
    except (OSError,ValueError) as exc:
        print('README update rejected: '+str(exc),file=sys.stderr);return 1

if __name__=='__main__':raise SystemExit(main())
