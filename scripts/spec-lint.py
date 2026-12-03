#!/usr/bin/env python3
"""Mechanical checks on SPEC.md and on references to it.

Run from anywhere: python3 scripts/spec-lint.py [repository root]

The checks are structural. They do not judge whether a reference names the
right section, only that the section exists.

1. Numbered headings in SPEC.md are unique and contiguous (no gap, no repeat).
2. Every section reference (the section sign followed by a number, ranges
   included) in SPEC.md and in the repository's sources and documents names a
   SPEC.md heading.
3. Terms that an earlier SPEC revision replaced do not reappear in the SPEC.md
   body. The change lists at the top of the document may name them.
4. Every spec:<name>:begin marker has exactly one matching end marker after it.
   Tests extract the text between such markers, so a lost marker would
   silently disable a test's input.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

SPEC_NAME = "SPEC.md"

# Replaced terms and the term that replaced each one. The first numbered
# section ("## 1.") ends the change lists; everything from there on is body.
REPLACED_TERMS = {
    "policyGeneration": "policySnapshotDigest / authorizationGeneration",
    "startTurn": "step()",
    "resumeTurn": "step()",
    "IDEMPOTENCY_KEY_REUSED": "IDEMPOTENCY_CONFLICT",
    "model.started": "model.effect.prepared",
    "model.completed": "model.settled",
    "tool.started": "tool.effect.prepared",
    "tool.completed": "tool.settled",
}

# Files whose section references are checked against SPEC.md.
REFERENCE_SUFFIXES = (".go", ".ts", ".mjs", ".py", ".md", ".proto", ".json", ".yaml", ".yml", ".sh")
SKIPPED_DIRECTORIES = {".git", "node_modules", "generated", "dist", "target", ".pnpm", ".wrangler"}
# Past reviews quote the section numbers of the SPEC revision they reviewed.
# This script's own tests use references into synthetic documents.
SKIPPED_FILE_PATTERN = re.compile(r"^(docs/review-.*\.md|scripts/tests/spec_lint_test\.py)$")

HEADING = re.compile(r"^(#{2,5})\s+(\d+(?:\.\d+)*)\.?\s+\S")
APPENDIX_HEADING = re.compile(r"^#{2,5}\s+(?:Appendix\s+)?([A-Z](?:\.\d+)*)\.\s+\S|^#{2,5}\s+([A-Z]\.\d+(?:\.\d+)*)\s+\S")
REFERENCE = re.compile(r"§\s?((?:\d+|[A-Z](?![A-Za-z]))(?:\.\d+)*)(?:\s?[–\-~]\s?(\d+(?:\.\d+)*))?")
MARKER = re.compile(r"<!--\s*spec:([a-z0-9-]+):(begin|end)\s*-->")
# A section sign right after an RFC number ("RFC 9110 §11.6.1") cites that RFC.
OTHER_DOCUMENT = re.compile(r"\bRFC\s?\d+,?\s*$")


def spec_headings(lines: list[str]) -> tuple[dict[str, int], list[str]]:
    """Returns numbered and appendix headings (number -> line) and problems."""
    problems: list[str] = []
    headings: dict[str, int] = {}
    previous: list[int] | None = None
    fenced = False
    for number, line in enumerate(lines, 1):
        if line.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        match = HEADING.match(line)
        if match:
            key = match.group(2)
            if key in headings:
                problems.append(f"{SPEC_NAME}:{number}: heading {key} repeats line {headings[key]}")
                continue
            headings[key] = number
            parts = [int(part) for part in key.split(".")]
            if previous is not None and not follows(previous, parts):
                problems.append(
                    f"{SPEC_NAME}:{number}: heading {key} does not follow "
                    f"{'.'.join(map(str, previous))}"
                )
            previous = parts
            continue
        match = APPENDIX_HEADING.match(line)
        if match:
            headings[match.group(1) or match.group(2)] = number
    return headings, problems


def follows(previous: list[int], current: list[int]) -> bool:
    """Whether current is the next heading number after previous."""
    if len(current) == len(previous) + 1:
        return current[:-1] == previous and current[-1] == 1
    if len(current) <= len(previous):
        depth = len(current)
        return current[:-1] == previous[: depth - 1] and current[-1] == previous[depth - 1] + 1
    return False


def references(line: str) -> list[str]:
    """SPEC section numbers a line refers to, with ranges like 15.3–15.4 or 18.1–4 expanded to both ends.

    A section of an RFC ("RFC 9110 §11.6.1") is not a SPEC reference.
    """
    found: list[str] = []
    for match in REFERENCE.finditer(line):
        if OTHER_DOCUMENT.search(line, 0, match.start()):
            continue
        first, last = match.group(1), match.group(2)
        found.append(first)
        if last:
            if "." in first and "." not in last:
                last = ".".join(first.split(".")[:-1] + [last])
            found.append(last)
    return found


def check_spec(lines: list[str]) -> tuple[dict[str, int], list[str]]:
    headings, problems = spec_headings(lines)
    body_start = next(
        (index for index, line in enumerate(lines) if HEADING.match(line) and HEADING.match(line).group(2) == "1"),
        0,
    )
    for number, line in enumerate(lines, 1):
        for reference in references(line):
            if reference not in headings:
                problems.append(f"{SPEC_NAME}:{number}: §{reference} names no heading")
        if number - 1 >= body_start:
            for term, replacement in REPLACED_TERMS.items():
                if re.search(rf"(?<![A-Za-z0-9_.]){re.escape(term)}(?![A-Za-z0-9_])", line):
                    problems.append(
                        f"{SPEC_NAME}:{number}: replaced term {term!r} is back in the body (now: {replacement})"
                    )
    problems.extend(check_markers(SPEC_NAME, lines))
    return headings, problems


def check_markers(name: str, lines: list[str]) -> list[str]:
    problems: list[str] = []
    seen: dict[str, list[tuple[str, int]]] = {}
    for number, line in enumerate(lines, 1):
        for match in MARKER.finditer(line):
            seen.setdefault(match.group(1), []).append((match.group(2), number))
    for marker, events in seen.items():
        kinds = [kind for kind, _ in events]
        if kinds != ["begin", "end"]:
            where = ", ".join(f"{kind}@{number}" for kind, number in events)
            problems.append(f"{name}: spec:{marker} needs exactly one begin followed by one end ({where})")
    return problems


def repository_files(root: Path):
    for directory, directories, files in os.walk(root):
        directories[:] = sorted(name for name in directories if name not in SKIPPED_DIRECTORIES)
        for name in sorted(files):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if relative == SPEC_NAME or not name.endswith(REFERENCE_SUFFIXES):
                continue
            if SKIPPED_FILE_PATTERN.match(relative):
                continue
            yield path, relative


def check_repository(root: Path, headings: dict[str, int]) -> list[str]:
    problems: list[str] = []
    for path, relative in repository_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if "§" not in text:
            continue
        for number, line in enumerate(text.split("\n"), 1):
            for reference in references(line):
                if reference not in headings:
                    problems.append(f"{relative}:{number}: §{reference} names no {SPEC_NAME} heading")
    return problems


def lint(root: Path) -> list[str]:
    spec = root / SPEC_NAME
    lines = spec.read_text(encoding="utf-8").split("\n")
    headings, problems = check_spec(lines)
    problems.extend(check_repository(root, headings))
    return problems


def main(arguments: list[str]) -> int:
    if len(arguments) > 1:
        print("usage: spec-lint.py [repository root]", file=sys.stderr)
        return 2
    root = Path(arguments[0]).resolve() if arguments else Path(__file__).resolve().parents[1]
    problems = lint(root)
    for problem in problems:
        print(problem)
    if problems:
        print(f"spec-lint: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
