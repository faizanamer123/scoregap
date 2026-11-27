#!/usr/bin/env python3
"""Build src/scoregap/knowledge/cwe_names.json from MITRE's official CWE catalogue.

Source: https://cwe.mitre.org/data/downloads.html -> https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
Standard library only.

Output shape:
  {"_meta": {"cwe_version": "...", "cwe_release_date": "...", "source_url": "...", "downloaded_at_utc": "...", ...},
   "CWE-79": {"name": "...", "abstraction": "Base", "status": "Stable",
              "kind": "weakness", "in_nvd_view_1003": true, "mapping_usage": "Allowed"},
   ...,
   "NVD-CWE-noinfo": {...}, "NVD-CWE-Other": {...}}

Required fields per entry: name, abstraction, status. Extra fields:
  kind              "weakness" | "grouping" | "view" | "nvd-pseudo". Groupings (called categories before CWE 5.0) and
                    views are included because older NVD records still reference ids such as CWE-264 or CWE-399.
  in_nvd_view_1003  True if the id is in CWE-1003 "Weaknesses for Simplified Mapping of Published Vulnerabilities",
                    the only view NVD analysts map to (https://nvd.nist.gov/vuln/cvmap/how-we-assess-acceptance-levels).
  mapping_usage     MITRE's vulnerability-mapping guidance (Allowed / Allowed-with-Review / Discouraged / Prohibited).

Usage:
  .venv/bin/python scripts/build_cwe_table.py                      # download and build
  .venv/bin/python scripts/build_cwe_table.py --zip path/to/cwec_latest.xml.zip   # build from a local copy
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SOURCE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
DOWNLOADS_PAGE = "https://cwe.mitre.org/data/downloads.html"
TERMS_URL = "https://cwe.mitre.org/about/termsofuse.html"
NVD_VIEW = "1003"
USER_AGENT = "scoregap-cwe-table/0.1 (research; MITRE CWE public download)"
OUT_PATH = Path(__file__).resolve().parents[1] / "src" / "scoregap" / "knowledge" / "cwe_names.json"

# NVD pseudo-CWE values. Names and definitions are from NVD's CWE slice page, as archived on 2023-12-14:
# https://web.archive.org/web/20231214104933/https://nvd.nist.gov/vuln/categories ("unkown" is sic in the original).
NVD_PSEUDO = {
    "NVD-CWE-noinfo": {
        "name": "Insufficient Information",
        "definition": "There is insufficient information about the issue to classify it; details are unkown or unspecified.",
    },
    "NVD-CWE-Other": {
        "name": "Other",
        "definition": "NVD is only using a subset of CWE for mapping instead of the entire CWE, and the weakness type "
                      "is not covered by that subset.",
    },
}
NVD_PSEUDO_SOURCE = "https://web.archive.org/web/20231214104933/https://nvd.nist.gov/vuln/categories"


def download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def local(tag: str) -> str:
    """Strip the XML namespace: '{http://cwe.mitre.org/cwe-8}Weakness' -> 'Weakness'."""
    return tag.rsplit("}", 1)[-1]


def child(elem: ET.Element, name: str) -> ET.Element | None:
    for c in elem:
        if local(c.tag) == name:
            return c
    return None


def mapping_usage(elem: ET.Element) -> str | None:
    notes = child(elem, "Mapping_Notes")
    usage = child(notes, "Usage") if notes is not None else None
    return usage.text.strip() if usage is not None and usage.text else None


def view_members(root: ET.Element, view_id: str) -> set[str]:
    """All ids in a graph view: direct Has_Member entries plus entries with a relationship scoped to that view."""
    members: set[str] = set()
    for section in root:
        for entry in section:
            if local(entry.tag) == "View" and entry.get("ID") == view_id:
                m = child(entry, "Members")
                for hm in (m if m is not None else []):
                    if local(hm.tag) == "Has_Member" and hm.get("CWE_ID"):
                        members.add(hm.get("CWE_ID"))
            rel = child(entry, "Related_Weaknesses")
            for r in (rel if rel is not None else []):
                if r.get("View_ID") == view_id and entry.get("ID"):
                    members.add(entry.get("ID"))
    return members


def build(xml_bytes: bytes, xml_name: str, zip_sha_note: str | None = None) -> dict:
    root = ET.fromstring(xml_bytes)
    if local(root.tag) != "Weakness_Catalog":
        raise ValueError(f"unexpected root element {root.tag!r}")
    in_1003 = view_members(root, NVD_VIEW)
    table: dict[str, dict] = {}
    kinds = {"Weakness": "weakness", "Grouping": "grouping", "Category": "grouping", "View": "view"}
    counts: dict[str, int] = {}
    for section in root:
        for entry in section:
            kind = kinds.get(local(entry.tag))
            if kind is None or not entry.get("ID"):
                continue
            key = f"CWE-{entry.get('ID')}"
            table[key] = {
                "name": entry.get("Name"),
                "abstraction": entry.get("Abstraction") if kind == "weakness" else None,
                "status": entry.get("Status"),
                "kind": kind,
                "in_nvd_view_1003": entry.get("ID") in in_1003,
                "mapping_usage": mapping_usage(entry),
            }
            counts[kind] = counts.get(kind, 0) + 1
    for key, info in NVD_PSEUDO.items():
        table[key] = {
            "name": info["name"],
            "abstraction": None,
            "status": "NVD pseudo-value (not a MITRE CWE)",
            "kind": "nvd-pseudo",
            "in_nvd_view_1003": True,  # used by NVD analysts alongside the CWE-1003 view
            "mapping_usage": None,
            "definition": info["definition"],
            "definition_source": NVD_PSEUDO_SOURCE,
        }
    meta = {
        "cwe_version": root.get("Version"),
        "cwe_release_date": root.get("Date"),
        "source_url": SOURCE_URL,
        "source_page": DOWNLOADS_PAGE,
        "xml_file": xml_name,
        "downloaded_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "counts": {**counts, "nvd_view_1003_members": len(in_1003), "nvd_pseudo": len(NVD_PSEUDO)},
        "license": "CWE content Copyright (c) 2006-2026, The MITRE Corporation. CWE is a trademark of The MITRE "
                   "Corporation. Used under the CWE Terms of Use: " + TERMS_URL,
    }
    if zip_sha_note:
        meta["local_zip"] = zip_sha_note
    return {"_meta": meta, **dict(sorted(table.items(), key=lambda kv: _sort_key(kv[0])))}


def _sort_key(key: str):
    suffix = key.split("-")[-1]
    return (0, int(suffix), key) if suffix.isdigit() else (1, 0, key)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zip", type=Path, help="use a local cwec_latest.xml.zip instead of downloading")
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    args = ap.parse_args(argv)

    raw = args.zip.read_bytes() if args.zip else download(SOURCE_URL)
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        xml_names = [n for n in zf.namelist() if n.endswith(".xml")]
        if len(xml_names) != 1:
            raise SystemExit(f"expected exactly one XML file in the archive, found {xml_names}")
        xml_bytes = zf.read(xml_names[0])
    data = build(xml_bytes, xml_names[0], zip_sha_note=str(args.zip) if args.zip else None)

    for must in ("CWE-79", "CWE-89", "CWE-416", "CWE-787", "NVD-CWE-noinfo", "NVD-CWE-Other"):
        if must not in data:
            raise SystemExit(f"sanity check failed: {must} missing")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    m = data["_meta"]
    print(f"wrote {args.out} : CWE {m['cwe_version']} ({m['cwe_release_date']}), {len(data) - 1} entries, counts={m['counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
