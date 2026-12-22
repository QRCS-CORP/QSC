#!/usr/bin/env python3
"""Retain the registered historical AES Actions ZIPs as verified release assets."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

REPOSITORY = "QRCS-CORP/QSC"
TAG = "qsc-aes-historical-evidence-2026-12"
REGISTER = Path(__file__).with_name("aes-archive-retention.json")


def gh(*args, stdout=None, check=True):
    return subprocess.run(["gh", *args], stdout=stdout or subprocess.PIPE,
                          stderr=subprocess.PIPE, check=check)


def api_json(path):
    return json.loads(gh("api", path).stdout)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify(path, item):
    if path.stat().st_size != item["bytes"] or sha256(path) != item["sha256"]:
        raise ValueError(f"Archive integrity mismatch: {path.name}")


def release_info():
    result = gh("api", f"repos/{REPOSITORY}/releases/tags/{TAG}", check=False)
    if result.returncode == 0:
        return json.loads(result.stdout)
    if b"HTTP 404" in result.stderr:
        return None
    raise RuntimeError(result.stderr.decode(errors="replace"))


def verify_tag(expected_commit):
    obj = api_json(f"repos/{REPOSITORY}/git/ref/tags/{TAG}")["object"]
    while obj["type"] == "tag":
        obj = api_json(f"repos/{REPOSITORY}/git/tags/{obj['sha']}")["object"]
    if obj["type"] != "commit" or obj["sha"] != expected_commit:
        raise ValueError("Existing release tag does not identify the registered revision")


def download_archive(item, directory):
    destination = directory / f"qsc-aes-{item['artifact_id']}.zip"
    if destination.exists():
        verify(destination, item)
        return destination
    partial = destination.with_suffix(".zip.partial")
    try:
        with partial.open("wb") as stream:
            gh("api", f"repos/{REPOSITORY}/actions/artifacts/{item['artifact_id']}/zip",
               stdout=stream)
        verify(partial, item)
        partial.replace(destination)
        return destination
    finally:
        if partial.exists():
            partial.unlink()


def verify_asset(asset, item, directory):
    expected_digest = "sha256:" + item["sha256"]
    if asset["size"] != item["bytes"]:
        raise ValueError(f"Existing release asset has wrong size: {asset['name']}")
    if asset.get("digest"):
        if asset["digest"] != expected_digest:
            raise ValueError(f"Existing release asset digest differs: {asset['name']}")
    else:
        # Independently retrieve the asset when the releases API does not return a digest.
        candidate = directory / (asset["name"] + ".release-check")
        try:
            with candidate.open("wb") as stream:
                gh("api", "-H", "Accept: application/octet-stream",
                   f"repos/{REPOSITORY}/releases/assets/{asset['id']}", stdout=stream)
            verify(candidate, item)
        finally:
            if candidate.exists():
                candidate.unlink()


def load_register():
    register = json.loads(REGISTER.read_text(encoding="utf-8"))
    if register["repository"] != REPOSITORY:
        raise ValueError("Unexpected repository identity")
    archives = register["original_aes_archives"]["archives"]
    if len(archives) != 25 or len({x["artifact_id"] for x in archives}) != 25:
        raise ValueError("Expected 25 unique registered archive identities")
    for item in archives:
        if not isinstance(item["artifact_id"], int) or item["bytes"] <= 0:
            raise ValueError("Invalid archive identity")
        if len(item["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in item["sha256"]):
            raise ValueError("Invalid SHA-256")
    if sum(x["bytes"] for x in archives) != register["original_aes_archives"]["total_bytes"]:
        raise ValueError("Archive size total differs from register")
    return register, archives


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("qsc-aes-retained-archives"))
    parser.add_argument("--check-register", action="store_true",
                        help="Validate local archive register without network access")
    parser.add_argument("--publish", action="store_true",
                        help="Create or update the dedicated versioned release after verifying every ZIP")
    args = parser.parse_args()
    register, archives = load_register()
    if args.check_register:
        if args.publish:
            parser.error("--check-register and --publish are mutually exclusive")
        print(f"Validated {len(archives)} archive identities, "
              f"{sum(x['bytes'] for x in archives)} expected bytes")
        return
    args.directory.mkdir(parents=True, exist_ok=True)
    release = release_info() if args.publish else None
    if release:
        verify_tag(register["reviewed_checkout"])
    existing = {x["name"]: x for x in release["assets"]} if release else {}
    paths = []
    for item in archives:
        name = f"qsc-aes-{item['artifact_id']}.zip"
        if name in existing:
            verify_asset(existing[name], item, args.directory)
        else:
            paths.append(download_archive(item, args.directory))
        print(f"Verified {name}", flush=True)
    if not args.publish:
        print("Download-only verification complete")
        return
    if release is None:
        gh("release", "create", TAG, "--repo", REPOSITORY,
           "--target", register["reviewed_checkout"],
           "--title", "QSC historical AES qualification evidence",
           "--notes", "Original source-pinned qualification archives. "
           "Archive identities and SHA-256 values are registered in Assurance.")
    verify_tag(register["reviewed_checkout"])
    if paths:
        gh("release", "upload", TAG, "--repo", REPOSITORY, *(str(path) for path in paths))
    release = release_info()
    if release is None:
        raise RuntimeError("Release unavailable following publication")
    asset_map = {x["name"]: x for x in release["assets"]}
    verified = []
    for item in archives:
        asset = asset_map.get(f"qsc-aes-{item['artifact_id']}.zip")
        if asset is None:
            raise ValueError(f"Release asset missing for {item['artifact_id']}")
        verify_asset(asset, item, args.directory)
        verified.append({"artifact_id": item["artifact_id"], "sha256": item["sha256"],
                         "bytes": item["bytes"], "release_asset_id": asset["id"],
                         "url": asset["browser_download_url"]})
    proof = {"schema_version": "1.0", "repository": REPOSITORY,
             "release_tag": TAG, "release_url": release["html_url"],
             "release_target_commit": register["reviewed_checkout"],
             "verified_at": datetime.now(timezone.utc).isoformat(),
             "verified_archive_count": len(verified), "archives": verified}
    out = args.directory / "release-verification.json"
    out.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    # Publish the verification record once. Never overwrite existing archive assets.
    if out.name not in asset_map:
        gh("release", "upload", TAG, "--repo", REPOSITORY, str(out))
    print(f"Verified {len(verified)} durable release assets: {release['html_url']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Retention failed: {exc}", file=sys.stderr)
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            print(exc.stderr.decode(errors="replace"), file=sys.stderr)
        sys.exit(1)
