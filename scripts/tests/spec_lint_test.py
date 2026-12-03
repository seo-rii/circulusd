"""Tests for scripts/spec-lint.py on small synthetic documents."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "spec-lint.py"
SPEC = importlib.util.spec_from_file_location("spec_lint", SCRIPT)
spec_lint = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = spec_lint
SPEC.loader.exec_module(spec_lint)

CLEAN = """# Title

### v2 changes

- replaced `policyGeneration` and `startTurn` (§2.1, §A.1)

## 1. Overview

See §2, §2.1–2.2 and §A.1.

## 2. Model

### 2.1 First

### 2.2 Second

```text
## 9. not a heading inside a fence
```

<!-- spec:example:begin -->
example
<!-- spec:example:end -->

## Appendix A. Notes

### A.1 Detail
"""


class SpecLintTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def lint(self, spec: str, files: dict[str, str] | None = None) -> list[str]:
        (self.root / "SPEC.md").write_text(spec, encoding="utf-8")
        for name, text in (files or {}).items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return spec_lint.lint(self.root)

    def test_clean_document_has_no_problems(self):
        self.assertEqual(self.lint(CLEAN), [])

    def test_dangling_reference_in_spec(self):
        problems = self.lint(CLEAN.replace("See §2,", "See §2, §3.4,"))
        self.assertEqual(len(problems), 1)
        self.assertIn("§3.4 names no heading", problems[0])

    def test_range_end_is_checked(self):
        problems = self.lint(CLEAN.replace("§2.1–2.2", "§2.1–2.5"))
        self.assertEqual(len(problems), 1)
        self.assertIn("§2.5", problems[0])

    def test_short_range_end_inherits_the_parent(self):
        self.assertEqual(self.lint(CLEAN.replace("§2.1–2.2", "§2.1–2")), [])
        problems = self.lint(CLEAN.replace("§2.1–2.2", "§2.1–7"))
        self.assertEqual(len(problems), 1)
        self.assertIn("§2.7", problems[0])

    def test_numbering_gap_and_repeat(self):
        problems = self.lint(CLEAN.replace("### 2.2 Second", "### 2.3 Second").replace("§2.1–2.2", "§2.1"))
        self.assertTrue(any("heading 2.3 does not follow 2.1" in problem for problem in problems), problems)
        problems = self.lint(CLEAN.replace("### 2.2 Second", "### 2.1 Second").replace("§2.1–2.2", "§2.1"))
        self.assertTrue(any("heading 2.1 repeats" in problem for problem in problems), problems)

    def test_replaced_term_is_allowed_in_the_change_list_only(self):
        problems = self.lint(CLEAN.replace("## 2. Model", "## 2. Model\n\nThe `policyGeneration` axis."))
        self.assertEqual(len(problems), 1)
        self.assertIn("replaced term 'policyGeneration'", problems[0])

    def test_replaced_term_must_match_a_whole_name(self):
        body = "## 2. Model\n\n`policyGenerationDigest`, `tool.completedAt` and `restartTurn` are other names."
        self.assertEqual(self.lint(CLEAN.replace("## 2. Model", body)), [])

    def test_marker_without_end(self):
        problems = self.lint(CLEAN.replace("<!-- spec:example:end -->\n", ""))
        self.assertEqual(len(problems), 1)
        self.assertIn("spec:example", problems[0])

    def test_reference_from_another_file(self):
        problems = self.lint(CLEAN, {
            "internal/x/probe.go": '// SPEC §2.2 is fine, SPEC §8.1 is not.\n',
            "docs/notes.md": "See § \"Some heading\" and § State handling; neither is a section number.\n",
            "docs/review-2026-01-01.md": "An old review may cite §99.9.\n",
            "node_modules/pkg/readme.md": "§77.7\n",
        })
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("internal/x/probe.go:1: §8.1"), problems)

    def test_rfc_section_is_not_a_spec_reference(self):
        problems = self.lint(CLEAN, {
            "internal/x/http.go": "// RFC 9110 §11.6.1 and RFC9110 §15.5.2 are not SPEC sections; SPEC §8.1 is.\n",
        })
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith("internal/x/http.go:1: §8.1"), problems)

    def test_repository_is_clean(self):
        self.assertEqual(spec_lint.lint(SCRIPT.parents[1]), [])


if __name__ == "__main__":
    unittest.main()
