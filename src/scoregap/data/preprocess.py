"""Turn raw NVD JSON 2.0 feeds into one compact record per CVE.

Label provenance is the core concern here. In NVD JSON, `metrics.cvssMetricV31[]`
can hold scores from several organisations. We identify NIST's own score by
`source == "nvd@nist.gov"`, never by `type == "Primary"`: in the 2026 feed,
798 "Primary" entries come from other organisations and 75 NIST entries are
typed "Secondary" (see DECISIONS.md, D-03).

Output: data/processed/nvd_records.jsonl.gz and data/processed/preprocess_stats.json

Usage:
    python -m scoregap.data.preprocess
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import re
import sys
from pathlib import Path

from scoregap.data.textprep import clean_description

ROOT = Path(__file__).resolve().parents[3]
RAW_DIR = ROOT / "data" / "raw"
OUT_DIR = ROOT / "data" / "processed"

NIST = "nvd@nist.gov"
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"  # CISA ADP ("Vulnrichment")
WORDPRESS = re.compile(r"\bWordPress\b", re.I)


def _score_entry(entry: dict) -> dict:
    data = entry["cvssData"]
    return {
        "source": entry["source"],
        "type": entry.get("type"),
        "vector": data["vectorString"],
        "score": data["baseScore"],
        "severity": data["baseSeverity"],
    }


def extract(cve: dict, feed_year: int) -> dict | None:
    """One record per CVE, or None for rejected CVEs / CVEs without an English description."""
    if cve.get("vulnStatus") == "Rejected":
        return None
    english = [d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"]
    if not english or not english[0].strip():
        return None
    raw = english[0]
    cleaned = clean_description(raw)
    cna = cve.get("sourceIdentifier")

    v31 = cve.get("metrics", {}).get("cvssMetricV31", [])
    nist = [e for e in v31 if e["source"] == NIST]
    cna_scores = [e for e in v31 if e["source"] == cna and e["source"] != NIST]
    adp = [e for e in v31 if e["source"] == CISA_ADP]
    others = [e for e in v31 if e["source"] not in {NIST, cna, CISA_ADP}]

    def cwes(source_filter) -> list[str]:
        values = []
        for weakness in cve.get("weaknesses", []):
            if source_filter(weakness["source"]):
                for desc in weakness.get("description", []):
                    if desc["value"] not in values:
                        values.append(desc["value"])
        return values

    return {
        "id": cve["id"],
        "feed_year": feed_year,
        "published": cve["published"][:10],
        "last_modified": cve.get("lastModified", "")[:10],
        "status": cve.get("vulnStatus"),
        "cna": cna,
        "description_raw": raw,
        "description": cleaned["text"],
        "desc_had_cvss": cleaned["had_cvss"],
        "desc_truncated": cleaned["truncated"],
        "is_wordpress": bool(WORDPRESS.search(raw)),
        "nist_v31": _score_entry(nist[0]) if nist else None,
        "nist_v31_count": len(nist),
        "nist_cwes": cwes(lambda s: s == NIST),
        "cna_v31": _score_entry(cna_scores[0]) if cna_scores else None,
        "cna_cwes": cwes(lambda s: s == cna and s != NIST),
        "adp_v31": _score_entry(adp[0]) if adp else None,
        "other_v31": [_score_entry(e) for e in others],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--raw-dir", type=Path, default=RAW_DIR)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    args = parser.parse_args(argv)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    feeds = sorted(args.raw_dir.glob("nvdcve-2.0-*.json.gz"))
    if not feeds:
        raise SystemExit(f"no feeds in {args.raw_dir}; run python -m scoregap.data.download first")
    stats = collections.defaultdict(collections.Counter)
    seen_ids: set[str] = set()
    out_path = args.out_dir / "nvd_records.jsonl.gz"
    with gzip.open(out_path, "wt", encoding="utf-8") as out:
        for feed in feeds:
            year = int(feed.name.split("-")[2].split(".")[0])
            data = json.load(gzip.open(feed))
            for item in data["vulnerabilities"]:
                cve = item["cve"]
                stats[year]["cves_in_feed"] += 1
                record = extract(cve, year)
                if record is None:
                    stats[year]["dropped_rejected_or_no_english"] += 1
                    continue
                if record["id"] in seen_ids:
                    stats[year]["duplicate_id"] += 1
                    continue
                seen_ids.add(record["id"])
                stats[year]["records"] += 1
                pub_year = record["published"][:4]
                stats[year][f"published_{pub_year}"] += 1
                if record["nist_v31"]:
                    stats[year]["nist_v31"] += 1
                    stats[year][f"nist_v31_published_{pub_year}"] += 1
                    if record["nist_v31"]["type"] != "Primary":
                        stats[year]["nist_v31_typed_secondary"] += 1
                    if record["nist_cwes"]:
                        stats[year]["nist_v31_and_nist_cwe"] += 1
                if record["nist_v31_count"] > 1:
                    stats[year]["multiple_nist_v31_entries"] += 1
                if record["cna_v31"]:
                    stats[year]["cna_v31"] += 1
                    if record["cna_v31"]["type"] == "Primary":
                        stats[year]["cna_v31_typed_primary"] += 1
                if record["adp_v31"]:
                    stats[year]["cisa_adp_v31"] += 1
                if record["other_v31"]:
                    stats[year]["third_party_v31"] += 1
                stats[year]["desc_had_cvss"] += record["desc_had_cvss"]
                stats[year]["desc_truncated"] += record["desc_truncated"]
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
            del data
            s = stats[year]
            print(f"{feed.name}: {s['records']} records, NIST v3.1 on {s['nist_v31']}, "
                  f"CNA v3.1 on {s['cna_v31']}, CVSS text stripped from {s['desc_had_cvss']}, "
                  f"truncated {s['desc_truncated']}", flush=True)

    manifest = json.loads((args.raw_dir / "manifest.json").read_text())
    summary = {
        "raw_feeds": {y: {"json_sha256": e["json_sha256"], "feed_modified": e["meta_lastModifiedDate"]}
                      for y, e in manifest["feeds"].items()},
        "per_feed": {str(k): dict(v) for k, v in sorted(stats.items())},
        "total_records": len(seen_ids),
    }
    (args.out_dir / "preprocess_stats.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("wrote", out_path, "and preprocess_stats.json;", len(seen_ids), "records")
    return 0


if __name__ == "__main__":
    sys.exit(main())
