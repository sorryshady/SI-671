"""Download pinned ATT&CK sources with verified HTTPS, hashes and atomic publication."""

import argparse
import hashlib
import json
from pathlib import Path
import ssl
import sys
import tempfile
from urllib.request import urlopen

import certifi

ROOT = Path(__file__).resolve().parents[1]


def fetch(url, destination, expected_sha256, timeout=60):
    destination = Path(destination)
    if destination.exists() and hashlib.sha256(destination.read_bytes()).hexdigest() == expected_sha256:
        return {"status": "verified_cache", "url": url, "bytes": destination.stat().st_size, "sha256": expected_sha256}
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with urlopen(url, timeout=timeout, context=ssl.create_default_context(cafile=certifi.where())) as response:
            with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".download-", delete=False) as output:
                temporary = Path(output.name)
                digest, size = hashlib.sha256(), 0
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            length = response.headers.get("Content-Length")
            if length is not None and size != int(length):
                raise ValueError("truncated response: Content-Length mismatch")
            if digest.hexdigest() != expected_sha256:
                raise ValueError(f"SHA-256 mismatch for {destination.name}")
        temporary.replace(destination)
        return {"status": "downloaded", "url": url, "bytes": size, "sha256": expected_sha256}
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def download_all(raw_directory):
    manifest = json.loads((ROOT / "data/validation.json").read_text())
    license_source = json.loads((ROOT / "scripts/license_source.json").read_text())
    license_bytes = (ROOT / "scripts/MITRE-LICENSE.txt").read_bytes()
    if hashlib.sha256(license_bytes).hexdigest() != license_source["sha256"]:
        raise ValueError("bundled upstream license hash mismatch")
    sources = {}
    for release, source in manifest["sources"].items():
        sources[release] = fetch(source["url"], raw_directory / source["filename"], source["sha256"])
    # Distribute the original snapshot notices separately from the current upstream license.
    (raw_directory / "MITRE-LICENSE.txt").write_bytes(license_bytes)
    notices = "\n\n".join(f"Enterprise ATT&CK {release}\n" + "\n".join(source["copyright_notices"])
                          for release, source in manifest["sources"].items()) + "\n"
    (raw_directory / "RELEASE-NOTICES.txt").write_text(notices, encoding="utf-8")
    return {"sources": sources, "license_source": license_source, "license_reference": manifest["license_reference"],
            "release_notices": {release: source["copyright_notices"] for release, source in manifest["sources"].items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(download_all(args.raw_directory), indent=2, sort_keys=True))
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
