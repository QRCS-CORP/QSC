#!/usr/bin/env bash
# QSA-LEAN-00 runs in the pinned upstream VCVio workspace.
set -euo pipefail
: "${SRC:?}" "${OUT:?}" "${RUNNER_TEMP:?}"
test "$(uname -m)" = x86_64
test "$(git rev-parse HEAD)" = 7afd4eb5305c91131136797f3b7b477c651b85cd
test "$(cat lean-toolchain)" = leanprover/lean4:v4.37.0
git -C "$GITHUB_WORKSPACE/qsc" rev-parse HEAD | grep -Fx "$GITHUB_SHA"
cp lean-toolchain lake-manifest.json "$SRC/qualification.json" "$OUT/"
df -h "$RUNNER_TEMP"
python3 - "$SRC/qualification.json" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path(sys.argv[1]).read_text())
manifest = json.loads(pathlib.Path("lake-manifest.json").read_text())
if {p["name"]: p["rev"] for p in manifest["packages"]} != config["dependencies"]:
    sys.exit("Unexpected transitive dependency lock")
PY
dist="$RUNNER_TEMP/lean.tar.zst"
url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lean"]["url"])' "$SRC/qualification.json")
digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lean"]["sha256"])' "$SRC/qualification.json")
curl --proto '=https' --proto-redir '=https' --retry 4 --retry-all-errors --connect-timeout 30 -fsSL "$url" -o "$dist"
echo "$digest  $dist" | sha256sum -c -
mkdir -p "$RUNNER_TEMP/lean"
tar --zstd -xf "$dist" --strip-components=1 -C "$RUNNER_TEMP/lean"
rm "$dist"
export PATH="$RUNNER_TEMP/lean/bin:$PATH"
unset LEAN_PATH LEAN_SRC_PATH LEAN_SYSROOT
lean --version
lake --version
mapfile -t targets < <(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1]))["modules"],sep="\n")' "$SRC/qualification.json")
test "${#targets[@]}" = 2
# Limit the cache request and build to the two controls' import closure.
lake exe cache get "${targets[@]}"
lake build "${targets[@]}"
cmp "$OUT/lake-manifest.json" lake-manifest.json
df -h "$RUNNER_TEMP"
