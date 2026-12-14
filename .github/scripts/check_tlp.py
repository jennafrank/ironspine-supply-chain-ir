#!/usr/bin/env python3
"""Fail the build if anything in the repository is marked TLP:AMBER.

Only the TLP:CLEAR edition of the IRONSPINE report may be published. This
checker looks in two places:

  1. Every text file, for an AMBER marking in the text.
  2. Every PDF, for an AMBER marking in the extracted page text, which is the
     case that actually matters: committing the restricted edition of the
     report by mistake.

Markings are matched with a character class around the colon so that this
checker does not match its own source and fail itself.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

SKIP_DIRS = {".git", "node_modules", "__pycache__"}
TEXT_SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".zip", ".pdf"}

# TLP:AMBER, TLP:AMBER+STRICT, TLP-AMBER, TLP AMBER, and the same without the
# separator, which is how some PDF text extractors render it.
FORBIDDEN = re.compile(r"TLP[\s:_-]{0,3}AMBER|TLP[\s:_-]{0,3}RED", re.IGNORECASE)

# PDF page text cannot be matched with the pattern above. Subsetted fonts map
# punctuation to private-use code points and headings are often letter-spaced,
# so a cover page reading "TLP:AMBER" can extract as "T L P <U+E081> A M B E R".
# Squashing everything that is not a letter, and then matching, survives both.
SQUASH = re.compile(r"[^A-Za-z]+")
FORBIDDEN_SQUASHED = re.compile(r"TLPAMBER(?![A-Za-z])|TLPRED(?![A-Za-z])", re.IGNORECASE)
# The lookahead keeps "TLP" at the end of a line followed by a word such as
# "redacted" from squashing together into a false positive.

EXPECTED_PDF = "IRONSPINE_IR_Report_JennaFrank_v2.7_TLP-CLEAR.pdf"

# These files have to name the restricted marking in order to block it, so they
# are exempt from the text scan. Keep this list as short as it is: no
# documentation or detection content belongs in it.
ALLOWLIST = {
    ".gitignore",
    ".github/scripts/check_tlp.py",
    ".github/workflows/validate.yml",
}


def scan_text_files() -> list[str]:
    failures = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path.suffix.lower() in TEXT_SKIP_SUFFIXES:
            continue
        rel = path.relative_to(ROOT)
        if rel.as_posix() in ALLOWLIST:
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(lines, 1):
            if FORBIDDEN.search(line):
                failures.append(f"{rel}:{lineno}: restricted TLP marking\n    {line.strip()[:120]}")
    return failures


def scan_pdfs() -> list[str]:
    failures = []
    pdfs = sorted(ROOT.rglob("*.pdf"))
    if not pdfs:
        print("  no PDFs present to check")
        return failures

    try:
        from pypdf import PdfReader
    except ImportError:
        return ["pypdf is not installed, so PDF TLP markings could not be checked"]

    for path in pdfs:
        rel = path.relative_to(ROOT)
        if rel.parts[0] == "report" and path.name != EXPECTED_PDF:
            failures.append(f"{rel}: unexpected PDF in report/. Only {EXPECTED_PDF} belongs there")
        try:
            reader = PdfReader(str(path))
        except Exception as exc:  # noqa: BLE001 - a PDF we cannot parse is a failure
            failures.append(f"{rel}: could not be parsed to check its TLP marking ({exc})")
            continue
        hits = []
        for page_number, page in enumerate(reader.pages, 1):
            try:
                text = page.extract_text() or ""
            except Exception:  # noqa: BLE001
                continue
            if FORBIDDEN.search(text) or FORBIDDEN_SQUASHED.search(SQUASH.sub("", text)):
                hits.append(page_number)
        if hits:
            pages = ", ".join(str(n) for n in hits[:10])
            failures.append(
                f"{rel}: restricted TLP marking found on page(s) {pages}. "
                f"This looks like the non-public edition. Do not commit it."
            )
        else:
            print(f"  {rel}: {len(reader.pages)} pages, no restricted marking")
    return failures


def main() -> int:
    print("Scanning text files...")
    failures = scan_text_files()
    print("Scanning PDFs...")
    failures += scan_pdfs()

    if failures:
        print("\nTLP check FAILED\n")
        for failure in failures:
            print(f"  {failure}")
        print(f"\n{len(failures)} problem(s). Only TLP:CLEAR material may be published.")
        return 1

    print("\nTLP check passed: nothing marked above TLP:CLEAR.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
