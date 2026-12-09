# Public QSC repository overlay application

This overlay contains the current native source, QSCTest, ACVP, CAVP, supporting CMake files, platform adapters and the supplied public native API help. It is not a substitute for an existing Git clone. The supplied `github.zip` provides the original public README, license, security policies, attributes and five workflow files. This overlay incorporates them directly, updating the README and `build.yml` and adding native/CAVP path filters to the offline ACVP workflow. The existing CodeQL, native ACVP and manual Demo workflows are retained byte-for-byte. Retain historical PDF/evidence records and Git history. No new ACVTS Demo sessions are requested.

Extract the overlay into the root of your existing local public QSC checkout. Inspect `git status` and `git diff` before staging. The README in this overlay is already updated from the supplied original; no updater execution is needed. The following commands are retained for reference and for inspecting the original update procedure:

```sh
python Tools/Repository/update_readme.py README.md --check
python Tools/Repository/update_readme.py README.md
```

The updater originally required the known public README headings and existing badges, preserves the fourteen badges (updates the language badge's C17 label), preserves the original substantive sections and creates a local `.md.before-repository-split` backup. Do not commit that backup. The corporate website is used for main publication links; confirm current editions and URL availability before publishing. Previously published wrapper PDFs remain literature, not private SDK source. No SDK source, private release evidence, or commercial wrapper PDFs are added to this public overlay. Review existing tracked paths before any deletion; this overlay does not delete existing tracked files. The supplied generated native help is copied without regeneration, and may predate new algorithms. Regenerate from the authoritative Doxygen configuration when available.

Public Linux build:

```sh
cmake -S . -B build/qsc -G Ninja -DCMAKE_BUILD_TYPE=Release -DQSC_PROFILE=FULL -DQSC_ENABLE_TESTS=ON -DQSC_ENABLE_QSCTEST=ON
cmake --build build/qsc --parallel 4
ctest --test-dir build/qsc --output-on-failure
```

Run the interactive console with `Source/QSCTest` as its working directory, for example `../../build/qsc/Source/QSCTest/qsctest` from there. It prompts before full qualification and benchmarks. Do not interpret its aggregate exit code as proof every printed test passed. Run CAVP using its existing solution or the ACVP CMake target; use `Source/CAVP` as working directory for KAT paths. Use `cmake -S Source/ACVP -B build/acvp -DCMAKE_BUILD_TYPE=Release` for the offline adapter. Existing workflows explicitly use the dependency checkout; local standalone configuration now falls back to the adjacent Source tree.
