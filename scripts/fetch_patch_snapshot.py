#!/usr/bin/env python3
"""Fetch vendor patch-availability data from the live MSRC SUG v2.0 API.

Writes an offline snapshot used by ``anubis sync-patches`` and ``seed-demo``
so tests and fresh installs do not depend on network access. Re-run this
script to refresh the snapshot:

    PYTHONPATH=backend .venv/bin/python scripts/fetch_patch_snapshot.py
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.config import get_settings  # noqa: E402
from app.patch import MsrcPatchProvider, PatchProviderError  # noqa: E402
from app.utils import iso_utc, utcnow  # noqa: E402

DEFAULT_CVES = (
    "CVE-2024-38063",
    "CVE-2024-43451",
    "CVE-2024-49138",
    "CVE-2025-21298",
    "CVE-2025-21391",
    "CVE-2025-21418",
    "CVE-2025-24054",
    "CVE-2025-24983",
    "CVE-2025-26633",
    "CVE-2025-29824",
    "CVE-2025-33053",
    # Non-Microsoft CVEs are included to prove that absence of a vendor
    # Windows update in MSRC is reported as `unknown`, never "no patch".
    "CVE-2019-0708",
    "CVE-2020-1472",
    "CVE-2021-44228",
    "CVE-2023-27350",
    "CVE-2023-34362",
    "CVE-2023-4966",
    "CVE-2026-20131",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--cves", default=",".join(DEFAULT_CVES))
    args = parser.parse_args()
    settings = get_settings()
    output = args.output or settings.msrc_snapshot_path
    cves = [cve.strip().upper() for cve in args.cves.split(",") if cve.strip()]
    generated_at = utcnow()
    entries: dict[str, dict] = {}
    with MsrcPatchProvider(settings.msrc_api_base, timeout=settings.http_timeout_seconds) as provider:
        for cve in cves:
            try:
                result = provider.lookup(cve, now=generated_at)
            except PatchProviderError as exc:
                print(f"{cve}: ERROR {exc}", file=sys.stderr)
                continue
            entries[cve] = result.as_dict()
            print(f"{cve}: {result.status} kb={result.kb} url={result.url}")
    payload = {
        "source": "Microsoft Security Update Guide (MSRC SUG v2.0) live snapshot",
        "api_base": settings.msrc_api_base,
        "generated_at": iso_utc(generated_at),
        "entries": entries,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(entries)} entries to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
