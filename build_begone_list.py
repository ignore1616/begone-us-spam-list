#!/usr/bin/env python3
"""Build a cleaned US spam blocklist XML (Apple plist) for Begone from FTC DNC data."""

from __future__ import annotations

import argparse
import csv
import gzip
import plistlib
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

FTC_BULK_URL = (
    "https://raw.githubusercontent.com/usacallerlookup/ftc-robocall-dataset/"
    "main/data/ftc-complaints-by-number.csv.gz"
)
TOLL_FREE_AREA_CODES = {"800", "833", "844", "855", "866", "877", "888"}


@dataclass
class NumberStats:
    """Aggregated complaint and robocall statistics for a normalized US number."""

    complaints: int = 0
    robocalls: int = 0

    @property
    def is_robocall(self) -> bool:
        return self.robocalls > 0


def normalize_us_number(raw: str) -> str | None:
    """Normalize a raw phone string to +1XXXXXXXXXX, or return None if invalid."""
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return None
    if digits[0] in ("0", "1"):
        return None
    return f"+1{digits}"


def area_code_of(e164: str) -> str:
    """Return the 3-digit NPA area code from a +1XXXXXXXXXX number."""
    return e164[2:5]


def load_template(template_path: Path) -> list[dict[str, Any]]:
    """Load existing Begone rules from an Apple plist XML file."""
    with template_path.open("rb") as f:
        data = plistlib.load(f)
    if not isinstance(data, list):
        raise ValueError(f"Expected top-level <array> in {template_path}, got {type(data).__name__}")
    return data


def load_allowlist(paths: Iterable[Path]) -> set[str]:
    """Load phone numbers to never block from .vcf, .csv, or .txt allowlist files."""
    allowed: set[str] = set()
    tel_re = re.compile(r"TEL[^:]*:(.+)", re.IGNORECASE)

    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"Allowlist file not found: {path}")
        suffix = path.suffix.lower()
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        if suffix == ".vcf":
            for line in text.splitlines():
                m = tel_re.match(line.strip())
                if m:
                    norm = normalize_us_number(m.group(1))
                    if norm:
                        allowed.add(norm)
        else:
            for line in text.splitlines():
                for token in re.split(r"[,;\t]+", line):
                    norm = normalize_us_number(token)
                    if norm:
                        allowed.add(norm)
    return allowed


def ingest_raw_ftc_csv(csv_path: Path, stats: dict[str, NumberStats]) -> tuple[int, int]:
    """Ingest a raw FTC DNC_Complaint_Numbers_*.csv file into stats."""
    total_rows = 0
    valid_rows = 0

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "Company_Phone_Number" not in reader.fieldnames:
            raise ValueError(
                f"CSV {csv_path} missing required 'Company_Phone_Number' column; "
                f"found {reader.fieldnames}"
            )
        for row in reader:
            total_rows += 1
            raw_num = (row.get("Company_Phone_Number") or "").strip()
            if not raw_num:
                continue
            normalized = normalize_us_number(raw_num)
            if normalized is None:
                continue
            valid_rows += 1
            entry = stats.setdefault(normalized, NumberStats())
            entry.complaints += 1
            if (row.get("Recorded_Message_Or_Robocall") or "").strip().upper() == "Y":
                entry.robocalls += 1

    return total_rows, valid_rows


def ingest_bulk_ftc_csv(bulk_path: Path, stats: dict[str, NumberStats]) -> tuple[int, int]:
    """Ingest an aggregated ftc-complaints-by-number.csv(.gz) dataset into stats."""
    total_rows = 0
    valid_rows = 0
    opener = gzip.open if bulk_path.suffix.lower() == ".gz" else Path.open

    with opener(bulk_path, "rt", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "phone" not in reader.fieldnames:
            raise ValueError(
                f"Bulk CSV {bulk_path} missing required 'phone' column; found {reader.fieldnames}"
            )
        for row in reader:
            total_rows += 1
            normalized = normalize_us_number(row.get("phone") or "")
            if normalized is None:
                continue
            try:
                c = int(row.get("complaints") or 0)
            except ValueError:
                continue
            try:
                r = int(row.get("robocalls") or 0)
            except ValueError:
                r = 0
            if c <= 0:
                continue
            valid_rows += 1
            entry = stats.setdefault(normalized, NumberStats())
            entry.complaints += c
            entry.robocalls += r

    return total_rows, valid_rows


def fetch_bulk_ftc_dataset(cache_path: Path, url: str = FTC_BULK_URL) -> Path:
    """Download the bulk FTC robocall dataset if not already cached locally."""
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "build_begone_list/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp, cache_path.open("wb") as out:
        out.write(resp.read())
    return cache_path


def build_blocklist(
    template_entries: list[dict[str, Any]],
    stats: dict[str, NumberStats],
    min_complaints: int,
    max_numbers: int,
    label: str,
    boost_area_codes: set[str] | None = None,
    boost_min_complaints: int = 2,
    boost_include_robocall: bool = True,
    allowlist: set[str] | None = None,
    exclude_toll_free: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Merge existing template entries with confidence-scored, allowlist-safe FTC offenders."""
    boost_codes = boost_area_codes or set()
    allowed = allowlist or set()

    existing_numbers: set[str] = set()
    merged: list[dict[str, Any]] = []

    for entry in template_entries:
        merged.append(dict(entry))
        raw_existing = str(entry.get("number", ""))
        norm_existing = normalize_us_number(raw_existing)
        existing_numbers.add(norm_existing if norm_existing is not None else raw_existing.strip())

    # (priority_tier, complaints, robocalls, number, entry_label)
    # priority_tier: 2 = boosted area code, 1 = high-confidence global
    candidates: list[tuple[int, int, int, str, str]] = []
    skipped_allowlist = 0
    skipped_duplicates = 0
    skipped_toll_free = 0

    for num, st in stats.items():
        if num in allowed:
            skipped_allowlist += 1
            continue
        if num in existing_numbers:
            skipped_duplicates += 1
            continue

        ac = area_code_of(num)
        if exclude_toll_free and ac in TOLL_FREE_AREA_CODES:
            skipped_toll_free += 1
            continue
        if ac in boost_codes:
            if st.complaints >= min_complaints:
                candidates.append((2, st.complaints, st.robocalls, num, label))
            elif st.complaints >= boost_min_complaints or (
                boost_include_robocall and st.complaints >= 1 and st.robocalls >= 1
            ):
                candidates.append((2, st.complaints, st.robocalls, num, f"{label} ({ac})"))
        elif st.complaints >= min_complaints:
            candidates.append((1, st.complaints, st.robocalls, num, label))

    candidates.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3]))

    added_boosted = 0
    added_global = 0
    for tier, _c, _r, num, entry_label in candidates[:max_numbers]:
        merged.append(
            {
                "addNational": "false",
                "category": "0",
                "number": num,
                "title": entry_label,
            }
        )
        existing_numbers.add(num)
        if tier == 2:
            added_boosted += 1
        else:
            added_global += 1

    summary = {
        "added_total": added_boosted + added_global,
        "added_boosted": added_boosted,
        "added_global": added_global,
        "candidates_total": len(candidates),
        "skipped_allowlist": skipped_allowlist,
        "skipped_duplicates": skipped_duplicates,
        "skipped_toll_free": skipped_toll_free,
    }
    return merged, summary


def validate_xml(xml_path: Path) -> int:
    """Verify the generated file is well-formed XML and valid plist; return entry count."""
    ET.parse(xml_path)
    with xml_path.open("rb") as f:
        parsed = plistlib.load(f)
    if not isinstance(parsed, list):
        raise ValueError("Validated plist root is not an array")
    return len(parsed)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a cleaned US spam blocklist XML for Begone from FTC DNC data."
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=Path("Begone-Blocked.xml"),
        help="Path to existing Begone-Blocked.xml template (default: Begone-Blocked.xml)",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        nargs="*",
        default=[],
        help="One or more raw FTC DNC_Complaint_Numbers_*.csv files",
    )
    parser.add_argument(
        "--bulk-csv",
        type=Path,
        nargs="*",
        default=[],
        help="One or more aggregated ftc-complaints-by-number.csv(.gz) files",
    )
    parser.add_argument(
        "--fetch-ftc-bulk",
        action="store_true",
        help="Download and ingest the bulk FTC robocall dataset (ftc-complaints-by-number.csv.gz)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(".cache"),
        help="Directory to cache downloaded bulk datasets (default: .cache)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("Begone-Blocked-Clean.xml"),
        help="Output XML path (default: Begone-Blocked-Clean.xml)",
    )
    parser.add_argument(
        "--min-complaints",
        type=int,
        default=3,
        help="Minimum global complaint count to include a number (default: 3)",
    )
    parser.add_argument(
        "--boost-area-codes",
        type=str,
        default="",
        help="Comma-separated 3-digit area codes to prioritize & apply semi-confirmed threshold (e.g. 317)",
    )
    parser.add_argument(
        "--boost-min-complaints",
        type=int,
        default=2,
        help="Minimum complaints for boosted area codes without robocall flag (default: 2)",
    )
    parser.add_argument(
        "--no-boost-robocall",
        action="store_true",
        help="Disable including 1-complaint robocall-flagged numbers in boosted area codes",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        nargs="*",
        default=[],
        help="Optional .vcf, .csv, or .txt files of known numbers to never block",
    )
    parser.add_argument(
        "--max-numbers",
        type=int,
        default=50000,
        help="Maximum number of new FTC entries to add (default: 50000)",
    )
    parser.add_argument(
        "--label",
        type=str,
        default="FTC Spam",
        help="Title label for new FTC entries (default: 'FTC Spam')",
    )
    parser.add_argument(
        "--exclude-toll-free",
        action="store_true",
        help="Exclude US toll-free area codes (800, 833, 844, 855, 866, 877, 888)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not args.template.is_file():
        print(f"Error: template file not found: {args.template}", file=sys.stderr)
        return 1

    bulk_paths = list(args.bulk_csv)
    if args.fetch_ftc_bulk:
        cached = args.cache_dir / "ftc-complaints-by-number.csv.gz"
        if not cached.is_file():
            print(f"Downloading bulk FTC dataset to {cached}...")
            fetch_bulk_ftc_dataset(cached)
        else:
            print(f"Using cached bulk FTC dataset: {cached}")
        bulk_paths.append(cached)

    if not args.csv and not bulk_paths:
        default_csv = Path("DNC_Complaint_Numbers_2026-12-15.csv")
        if default_csv.is_file():
            args.csv = [default_csv]
        else:
            print("Error: specify --csv, --bulk-csv, or --fetch-ftc-bulk", file=sys.stderr)
            return 1

    template_entries = load_template(args.template)
    allowlist = load_allowlist(args.allowlist) if args.allowlist else set()
    stats: dict[str, NumberStats] = {}

    for csv_path in args.csv:
        if not csv_path.is_file():
            print(f"Error: CSV file not found: {csv_path}", file=sys.stderr)
            return 1
        total_rows, valid_rows = ingest_raw_ftc_csv(csv_path, stats)
        print(f"Raw CSV {csv_path.name}: {total_rows:,} rows ({valid_rows:,} valid US)")

    for bulk_path in bulk_paths:
        if not bulk_path.is_file():
            print(f"Error: bulk CSV file not found: {bulk_path}", file=sys.stderr)
            return 1
        total_rows, valid_rows = ingest_bulk_ftc_csv(bulk_path, stats)
        print(f"Bulk CSV {bulk_path.name}: {total_rows:,} rows ({valid_rows:,} valid US)")

    boost_codes = {
        re.sub(r"\D", "", code)
        for code in args.boost_area_codes.split(",")
        if re.sub(r"\D", "", code)
    }

    print(f"Template entries loaded: {len(template_entries)}")
    if allowlist:
        print(f"Allowlist entries loaded: {len(allowlist):,}")
    print(f"Unique US numbers aggregated: {len(stats):,}")
    print("Complaint threshold breakdown:")
    for threshold in (2, 3, 5, 10):
        n = sum(1 for s in stats.values() if s.complaints >= threshold)
        print(f"  >= {threshold:2d} complaints: {n:,}")

    merged, summary = build_blocklist(
        template_entries=template_entries,
        stats=stats,
        min_complaints=args.min_complaints,
        max_numbers=args.max_numbers,
        label=args.label,
        boost_area_codes=boost_codes,
        boost_min_complaints=args.boost_min_complaints,
        boost_include_robocall=not args.no_boost_robocall,
        allowlist=allowlist,
        exclude_toll_free=args.exclude_toll_free,
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("wb") as f:
        plistlib.dump(merged, f, fmt=plistlib.FMT_XML, sort_keys=True)

    validated_count = validate_xml(args.output)
    size_bytes = args.output.stat().st_size

    print(
        f"Added {summary['added_total']:,} new entries "
        f"(boosted: {summary['added_boosted']:,}, global: {summary['added_global']:,}; "
        f"eligible pool: {summary['candidates_total']:,}; "
        f"skipped {summary['skipped_duplicates']} duplicates, "
        f"{summary['skipped_allowlist']} allowlisted, "
        f"{summary['skipped_toll_free']} toll-free)"
    )
    print(
        f"Output written & validated: {args.output} "
        f"({validated_count:,} total entries, {size_bytes:,} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
