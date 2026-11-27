"""Cross-check scoregap's CVSS v3.1 calculator against every v3.1 score NVD publishes.

For each metrics.cvssMetricV31[] entry in data/raw/nvdcve-2.0-<year>.json.gz this recomputes
baseScore, baseSeverity, impactScore and exploitabilityScore from cvssData.vectorString with
scoregap.inference.cvss_calculator and compares them with the published values. NVD's own
assessments (source == "nvd@nist.gov") and all other sources (CNAs, ADPs) are reported separately.

Feeds are streamed one CVE record at a time (json.JSONDecoder.raw_decode on a sliding buffer),
so memory stays low even though each uncompressed feed is hundreds of MB. If the Red Hat `cvss`
package is installed (dev extra), every mismatch is also scored by it, to tell a calculator bug
apart from an upstream record that is inconsistent with the specification.

Usage:
    python scripts/verify_calculator_against_nvd.py
    python scripts/verify_calculator_against_nvd.py --raw-dir data/raw --out results/calculator_verification.json
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
try:
    from scoregap.inference import cvss_calculator as calc
except ImportError:  # running from a checkout without `pip install -e .`
    sys.path.insert(0, str(ROOT / "src"))
    from scoregap.inference import cvss_calculator as calc

try:  # optional independent reference, only used to explain mismatches
    import cvss as reference
except ImportError:
    reference = None

NVD_SOURCE = "nvd@nist.gov"
GROUPS = ("nvd@nist.gov", "other_sources")
FIELDS = ("score", "severity", "impact", "exploitability")
MAX_EXAMPLES = 20
MAX_EXAMPLES_PER_KIND = 4  # keep the examples varied across group/field
CHUNK_CHARS = 1 << 20
MAX_RECORD_CHARS = 64 << 20  # a single CVE record larger than this means the feed is corrupt


def iter_cve_records(path: Path, header: dict | None = None):
    """Yield each element of the feed's top-level "vulnerabilities" array, one at a time.

    If `header` is given, the feed's "totalResults" value is stored in it (integrity check).
    """
    decoder = json.JSONDecoder()
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        buf, eof = "", False

        def refill(keep_from: int) -> None:
            nonlocal buf, eof
            chunk = fh.read(CHUNK_CHARS)
            eof = not chunk
            buf = buf[keep_from:] + chunk

        while True:  # find '"vulnerabilities" : ['
            key = buf.find('"vulnerabilities"')
            bracket = buf.find("[", key) if key != -1 else -1
            if bracket != -1:
                total = re.search(r'"totalResults"\s*:\s*(\d+)', buf[:key])
                if header is not None and total:
                    header["totalResults"] = int(total.group(1))
                break
            if eof:
                raise ValueError(f"{path.name}: no 'vulnerabilities' array")
            refill(0)

        pos = bracket + 1
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(buf):
                if eof:
                    raise ValueError(f"{path.name}: feed ends inside the vulnerabilities array")
                refill(pos)
                pos = 0
                continue
            if buf[pos] == "]":
                return
            try:
                record, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof or len(buf) - pos > MAX_RECORD_CHARS:
                    raise
                refill(pos)  # the record continues in the next chunk
                pos = 0
                continue
            yield record
            pos = end


def same_number(a: float, b) -> bool:
    return isinstance(b, (int, float)) and not isinstance(b, bool) and abs(a - b) < 1e-9


def reference_view(vector: str) -> dict | None:
    """Score a vector with the Red Hat `cvss` library (if installed), for explaining mismatches."""
    if reference is None:
        return None
    try:
        ref = reference.CVSS3(vector)
    except Exception as exc:  # the reference library rejects some malformed vectors too
        return {"error": str(exc)}
    from decimal import ROUND_HALF_UP, Decimal

    def tenth(x):
        return float(x.quantize(Decimal("0.1"), ROUND_HALF_UP))

    return {
        "score": ref.scores()[0],
        "severity": ref.severities()[0].upper(),
        "impact_exact": float(ref.isc),
        "impact": tenth(max(ref.isc, Decimal(0))),  # NVD reports a negative Impact as 0.0
        "exploitability_exact": float(ref.esc),
        "exploitability": tenth(ref.esc),
    }


def explain(field: str, computed: dict, published: dict, ref: dict | None) -> str:
    """One-line, fact-only note for a mismatching field (a human still has to judge it)."""
    if field == "severity" and isinstance(published["score"], (int, float)):
        try:
            implied = calc.severity(published["score"])
        except ValueError:
            implied = None
        if implied is not None and implied != published["severity"]:
            return "published baseSeverity is inconsistent with the published baseScore (upstream record)"
        if not same_number(computed["score"], published["score"]):
            return "consequence of a baseScore mismatch on the same entry"
    if ref is None:
        return "published value differs; reference library not installed, unverified"
    if "error" in ref:
        return f"published value differs; reference library rejects the vector: {ref['error']}"
    if ref.get(field) != computed[field]:
        return "CALCULATOR DISAGREES WITH REFERENCE LIBRARY (likely calculator bug)"
    return "published value differs from the spec formula; reference library agrees with calculator"


def new_group_stats() -> dict:
    return {
        "entries": 0,
        "vector_rejected": 0,
        "compared": 0,
        "entries_with_any_mismatch": 0,
        "mismatches": {f: 0 for f in FIELDS},
        "published_value_missing": {f: 0 for f in FIELDS},
        "rejected_reasons": Counter(),
        "mismatch_verdicts": Counter(),
        # Scope Changed with C:N/I:N/A:N: the spec Impact is negative (-0.21808); we report 0.0.
        "negative_raw_impact_entries": 0,
        "negative_raw_impact_published_impactScore": Counter(),
    }


def check_feed(path: Path, stats: dict, examples: list, example_kinds: Counter, all_mismatches: list) -> dict:
    """Compare every cvssMetricV31 entry of one feed; returns per-feed counters."""
    feed = {"file": path.name, "cve_records": 0, "cves_with_v31": 0, "v31_entries": 0}
    header: dict = {}
    for record in iter_cve_records(path, header):
        feed["cve_records"] += 1
        cve = record.get("cve", {})
        entries = (cve.get("metrics") or {}).get("cvssMetricV31") or []
        if entries:
            feed["cves_with_v31"] += 1
        for entry in entries:
            feed["v31_entries"] += 1
            check_entry(cve.get("id", "?"), entry, stats, examples, example_kinds, all_mismatches)
    feed["header_totalResults"] = header.get("totalResults")
    feed["all_records_read"] = header.get("totalResults") == feed["cve_records"]
    return feed


def check_entry(cve_id: str, entry: dict, stats: dict, examples: list, example_kinds: Counter, all_mismatches: list):
    source = entry.get("source")
    group = GROUPS[0] if source == NVD_SOURCE else GROUPS[1]
    g = stats[group]
    g["entries"] += 1
    data = entry.get("cvssData") or {}
    vector = data.get("vectorString")
    published = {
        "score": data.get("baseScore"),
        "severity": data.get("baseSeverity"),
        "impact": entry.get("impactScore"),
        "exploitability": entry.get("exploitabilityScore"),
    }
    try:
        metrics = calc.parse_vector(vector)
    except ValueError as exc:
        g["vector_rejected"] += 1
        prefix = vector.split("/")[0][:20] if isinstance(vector, str) else type(vector).__name__
        category = f"wrong prefix {prefix!r}" if "must start with" in str(exc) else str(exc)
        g["rejected_reasons"][category] += 1
        kind = (group, "vector_rejected")
        if len(examples) < MAX_EXAMPLES and example_kinds[kind] < MAX_EXAMPLES_PER_KIND:
            example_kinds[kind] += 1
            examples.append({"cve": cve_id, "source": source, "group": group, "field": "vector_rejected",
                             "vector": vector, "reason": str(exc)})
        return

    score = calc.base_score(metrics)
    impact, exploitability = calc.subscores(metrics)
    computed = {"score": score, "severity": calc.severity(score), "impact": impact, "exploitability": exploitability}
    g["compared"] += 1
    if metrics["S"] == "C" and metrics["C"] == metrics["I"] == metrics["A"] == "N":
        g["negative_raw_impact_entries"] += 1
        g["negative_raw_impact_published_impactScore"][repr(published["impact"])] += 1
    bad = []
    for field in FIELDS:
        if published[field] is None:
            g["published_value_missing"][field] += 1
        elif not (computed[field] == published[field] if field == "severity" else same_number(computed[field], published[field])):
            bad.append(field)
    if not bad:
        return
    g["entries_with_any_mismatch"] += 1
    ref = reference_view(vector)
    for field in bad:
        g["mismatches"][field] += 1
        verdict = explain(field, computed, published, ref)
        g["mismatch_verdicts"][f"{field}: {verdict}"] += 1
        item = {"cve": cve_id, "source": source, "group": group, "field": field, "vector": vector,
                "published": published[field], "computed": computed[field], "verdict": verdict}
        if field in ("impact", "exploitability") and ref and "error" not in ref:
            item["exact_unrounded"] = ref[f"{field}_exact"]
        if field == "severity":
            item["published_score"] = published["score"]
            item["computed_score"] = computed["score"]
        all_mismatches.append(item)
        kind = (group, field)
        if len(examples) < MAX_EXAMPLES and example_kinds[kind] < MAX_EXAMPLES_PER_KIND:
            example_kinds[kind] += 1
            examples.append(item)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--raw-dir", type=Path, default=ROOT / "data" / "raw")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "calculator_verification.json")
    args = parser.parse_args(argv)

    feeds = sorted(args.raw_dir.glob("nvdcve-2.0-*.json.gz"))
    if not feeds:
        print(f"no feeds found in {args.raw_dir}", file=sys.stderr)
        return 1
    manifest_path = args.raw_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text()).get("feeds", {}) if manifest_path.exists() else {}
    snapshot = {v["file"]: v.get("json_sha256") for v in manifest.values() if isinstance(v, dict) and "file" in v}

    stats = {g: new_group_stats() for g in GROUPS}
    examples: list = []
    example_kinds: Counter = Counter()
    all_mismatches: list = []
    feed_rows = []
    started = time.time()
    for path in feeds:  # one feed at a time; records are streamed, nothing is kept between feeds
        t0 = time.time()
        row = check_feed(path, stats, examples, example_kinds, all_mismatches)
        row["json_sha256"] = snapshot.get(path.name)
        row["seconds"] = round(time.time() - t0, 1)
        feed_rows.append(row)
        print(f"{path.name}: {row['cve_records']:>6} CVE records (header says {row['header_totalResults']}), "
              f"{row['v31_entries']:>6} v3.1 entries ({row['seconds']}s)")

    entries = sum(r["v31_entries"] for r in feed_rows)
    groups_out = {}
    for name, g in stats.items():
        groups_out[name] = {
            "entries": g["entries"],
            "vector_rejected": g["vector_rejected"],
            "compared": g["compared"],
            "entries_with_any_mismatch": g["entries_with_any_mismatch"],
            "mismatches": g["mismatches"],
            "published_value_missing": g["published_value_missing"],
            "rejected_reasons": dict(g["rejected_reasons"].most_common()),
            "mismatch_verdicts": dict(g["mismatch_verdicts"].most_common()),
            "negative_raw_impact_entries": g["negative_raw_impact_entries"],
            "negative_raw_impact_published_impactScore": dict(g["negative_raw_impact_published_impactScore"]),
        }
    result = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "calculator": "scoregap.inference.cvss_calculator",
        "reference_library_for_explanations": f"cvss {getattr(reference, '__version__', '?')}" if reference else None,
        "comparison": "score and severity exact; impact/exploitability to 1 decimal (abs diff < 1e-9)",
        "feeds_checked": len(feed_rows),
        "cve_records_read": sum(r["cve_records"] for r in feed_rows),
        "cves_with_v31": sum(r["cves_with_v31"] for r in feed_rows),
        "entries_checked": entries,
        "all_feeds_fully_read": all(r["all_records_read"] for r in feed_rows),
        "groups": groups_out,
        "total_mismatching_fields": len(all_mismatches),
        "mismatch_examples": examples,
        "all_mismatches": all_mismatches if len(all_mismatches) <= 500 else "omitted (more than 500)",
        "feeds": feed_rows,
        "seconds": round(time.time() - started, 1),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")

    print(f"\nfeeds checked: {result['feeds_checked']}   CVE records: {result['cve_records_read']}   "
          f"v3.1 entries checked: {entries}")
    for name, g in groups_out.items():
        print(f"\n[{name}] entries={g['entries']} compared={g['compared']} vector_rejected={g['vector_rejected']} "
              f"entries_with_any_mismatch={g['entries_with_any_mismatch']}")
        print("  mismatches: " + ", ".join(f"{f}={n}" for f, n in g["mismatches"].items()))
        if g["negative_raw_impact_entries"]:
            print(f"  S:C with C:N/I:N/A:N (spec Impact -0.21808, reported as 0.0): {g['negative_raw_impact_entries']} "
                  f"entries, published impactScore values {g['negative_raw_impact_published_impactScore']}")
        if any(g["published_value_missing"].values()):
            print("  published value missing: " + json.dumps(g["published_value_missing"]))
        for reason, n in g["rejected_reasons"].items():
            print(f"  rejected x{n}: {reason}")
        for verdict, n in g["mismatch_verdicts"].items():
            print(f"  mismatch x{n}: {verdict}")
    if examples:
        print(f"\nexamples (up to {MAX_EXAMPLES}):")
        for ex in examples:
            print("  " + json.dumps(ex))
    print(f"\nsaved {args.out} ({result['seconds']}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
