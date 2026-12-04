#!/usr/bin/env python3
"""Check the evidence in this folder against the SHA256 manifest written on FIN-WS01.

Usage (from the repository root or from this folder):
    python case/evidence/verify_hashes.py

The manifest was created by lab/investigation/collect_evidence.ps1 on the VM at
2026-11-30 02:19:51 UTC. Paths in it use Windows separators (artifacts\\diag.txt);
they are resolved relative to this folder.

The six EVTX files (raw_logs\\*.evtx) are not stored in the repository. Download
evtx_raw_logs.zip from the GitHub release and extract it here, so that the files
end up in case/evidence/raw_logs/, then run this script again.
"""
import csv
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "SHA256_manifest_collected_2026-11-30T02-19-51Z.csv"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def main() -> int:
    ok = mismatch = missing = 0
    with MANIFEST.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            rel = row["File"].replace("\\", "/")
            path = HERE / rel
            if not path.is_file():
                status = "MISSING"
                missing += 1
            elif sha256(path) == row["Hash"].upper():
                status = "OK"
                ok += 1
            else:
                status = "MISMATCH"
                mismatch += 1
            print(f"{status:<9}{rel}")

    total = ok + mismatch + missing
    print(f"\n{ok} of {total} files match the manifest", end="")
    if missing:
        print(f", {missing} missing (raw_logs/*.evtx come from evtx_raw_logs.zip in the release)", end="")
    if mismatch:
        print(f", {mismatch} DO NOT MATCH", end="")
    print()
    return 1 if mismatch else 0


if __name__ == "__main__":
    sys.exit(main())
