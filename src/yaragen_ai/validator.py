"""
YaraGen-AI - YARA Rule Validator
==================================

Validate YARA rules for:
- Syntax correctness
- Performance issues
- False positive estimation
- Quality scoring

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

import logging
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    yara = None  # type: ignore
    YARA_AVAILABLE = False

# Patterns that cause performance issues
SLOW_PATTERNS = [
    (r"\{\s*\?\?\s*\?\?\s*\?\?\s*\?\?\s*\}", "Excessive wildcards in hex string"),
    (r"/\.\*.*\.\*/", "Greedy regex with .* (use lazy quantifier)"),
    (r"\$\w+\s*=\s*/.*\.\+.*\.\+.*/", "Multiple greedy quantifiers in regex"),
    (r"for\s+all\s+", "'for all' can be slow on large files"),
    (r"#\w+\s*>\s*\d{3,}", "High occurrence count threshold"),
]

# Common false positive indicators
FP_INDICATORS = [
    (r'"\w{1,3}"\s+ascii', "Very short string (1-3 chars) - high FP risk"),
    (r'"[a-zA-Z]"\s+wide', "Single character wide string - high FP risk"),
    (r'\$\w+\s*=\s*"(the|and|for|this|that|with|from)"\s', "Common English word"),
    (r'condition:\s*\n\s*true', "Condition is always true"),
    (r'condition:\s*\n\s*any\s+of\s+them', "'any of them' with short strings = high FP"),
    (r'filesize\s*<\s*\d{9,}', "Very large filesize limit"),
]


@dataclass
class ValidationIssue:
    """A single validation issue found in a YARA rule."""
    severity: str  # "error", "warning", "info"
    message: str
    line: int = 0
    suggestion: str = ""


@dataclass
class ValidationResult:
    """Complete validation result for a YARA rule."""
    is_valid: bool = True
    rule_name: str = ""
    issues: List[ValidationIssue] = field(default_factory=list)
    quality_score: float = 0.0
    performance_rating: str = "unknown"
    fp_risk: str = "unknown"
    compile_time_ms: float = 0.0
    string_count: int = 0
    has_meta: bool = False
    has_condition: bool = False

    @property
    def error_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == "warning")


class YaraValidator:
    """
    Validates YARA rules for correctness, performance, and quality.
    """

    def __init__(self, benign_corpus_path: Optional[str] = None):
        """
        Args:
            benign_corpus_path: Optional directory of known-good files for
                               false positive testing.
        """
        self.benign_corpus_path = benign_corpus_path
        self._benign_files: Optional[List[str]] = None

    def validate(self, rule_text: str) -> ValidationResult:
        """Perform comprehensive validation of a YARA rule."""
        result = ValidationResult()

        # Extract rule name
        name_match = re.search(r"rule\s+(\w+)", rule_text)
        if name_match:
            result.rule_name = name_match.group(1)
        else:
            result.is_valid = False
            result.issues.append(ValidationIssue(
                severity="error",
                message="No valid rule name found",
                suggestion="Ensure rule starts with 'rule <name>'",
            ))
            return result

        # Syntax validation
        self._check_syntax(rule_text, result)

        # Structure validation
        self._check_structure(rule_text, result)

        # Performance validation
        self._check_performance(rule_text, result)

        # False positive risk
        self._check_false_positives(rule_text, result)

        # Meta section quality
        self._check_meta_quality(rule_text, result)

        # Compile test
        self._compile_test(rule_text, result)

        # FP corpus test
        if result.is_valid and self.benign_corpus_path:
            self._test_against_corpus(rule_text, result)

        # Compute quality score
        result.quality_score = self._compute_quality_score(result)

        return result

    def validate_file(self, file_path: str) -> ValidationResult:
        """Validate a YARA rule from a file."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Rule file not found: {file_path}")
        rule_text = path.read_text(encoding="utf-8")
        return self.validate(rule_text)

    def _check_syntax(self, rule_text: str, result: ValidationResult) -> None:
        """Check YARA syntax basics."""
        lines = rule_text.split("\n")

        # Check matching braces
        open_braces = rule_text.count("{")
        close_braces = rule_text.count("}")
        if open_braces != close_braces:
            result.is_valid = False
            result.issues.append(ValidationIssue(
                severity="error",
                message=f"Mismatched braces: {open_braces} open, {close_braces} close",
                suggestion="Check for missing opening or closing braces",
            ))

        # Check for unclosed strings
        in_string = False
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            # Skip comments
            if stripped.startswith("//"):
                continue
            # Count unescaped quotes
            quote_count = 0
            j = 0
            while j < len(stripped):
                if stripped[j] == '"' and (j == 0 or stripped[j - 1] != "\\"):
                    quote_count += 1
                j += 1
            if quote_count % 2 != 0:
                result.issues.append(ValidationIssue(
                    severity="warning",
                    message=f"Possible unclosed string on line {i}",
                    line=i,
                    suggestion="Check for missing closing quote",
                ))

        # Check hex string syntax
        hex_strings = re.findall(r"\{\s*([0-9A-Fa-f\s\?\[\]\(\)\|]+)\s*\}", rule_text)
        for hs in hex_strings:
            cleaned = re.sub(r"\s+", " ", hs.strip())
            # Check for odd-length hex bytes
            hex_bytes = re.findall(r"[0-9A-Fa-f\?]{1,2}", cleaned)
            for hb in hex_bytes:
                if len(hb) == 1 and hb != "?":
                    result.issues.append(ValidationIssue(
                        severity="warning",
                        message=f"Single hex digit '{hb}' in hex string (should be two digits)",
                        suggestion="Use two hex digits per byte (e.g., '0A' not 'A')",
                    ))

    def _check_structure(self, rule_text: str, result: ValidationResult) -> None:
        """Check rule structure (meta, strings, condition)."""
        has_meta = bool(re.search(r"\bmeta\s*:", rule_text))
        has_strings = bool(re.search(r"\bstrings\s*:", rule_text))
        has_condition = bool(re.search(r"\bcondition\s*:", rule_text))

        result.has_meta = has_meta
        result.has_condition = has_condition

        if not has_condition:
            result.is_valid = False
            result.issues.append(ValidationIssue(
                severity="error",
                message="Missing 'condition' section",
                suggestion="Every YARA rule must have a condition section",
            ))

        if not has_meta:
            result.issues.append(ValidationIssue(
                severity="warning",
                message="Missing 'meta' section",
                suggestion="Add meta with author, date, and description",
            ))

        if not has_strings and "condition" in rule_text:
            # Check if condition references strings
            cond_match = re.search(r"condition:\s*(.+?)(?:\}|$)", rule_text, re.DOTALL)
            if cond_match:
                cond_text = cond_match.group(1)
                if "$" in cond_text:
                    result.is_valid = False
                    result.issues.append(ValidationIssue(
                        severity="error",
                        message="Condition references strings but no strings section exists",
                    ))

        # Count strings
        string_defs = re.findall(r"\$\w+\s*=", rule_text)
        result.string_count = len(string_defs)

        if result.string_count > 100:
            result.issues.append(ValidationIssue(
                severity="warning",
                message=f"Very high string count ({result.string_count})",
                suggestion="Consider splitting into multiple rules for performance",
            ))

    def _check_performance(self, rule_text: str, result: ValidationResult) -> None:
        """Check for known performance issues."""
        perf_issues = 0

        for pattern, message in SLOW_PATTERNS:
            if re.search(pattern, rule_text):
                result.issues.append(ValidationIssue(
                    severity="warning",
                    message=f"Performance issue: {message}",
                    suggestion="Consider optimizing this pattern",
                ))
                perf_issues += 1

        # Check for regex without anchoring
        regex_strings = re.findall(r"\$\w+\s*=\s*/(.*?)/", rule_text)
        for rx in regex_strings:
            if ".+" in rx or ".*" in rx:
                if not rx.startswith("^") and not rx.endswith("$"):
                    result.issues.append(ValidationIssue(
                        severity="info",
                        message=f"Regex '{rx[:40]}...' has greedy quantifiers without anchors",
                        suggestion="Consider using lazy quantifiers or anchors",
                    ))
                    perf_issues += 1

        # Check for 'for' loops with 'all' and large expression sets
        for_all_matches = re.findall(
            r"for\s+all\s+\w+\s+in\s+\(([^)]+)\)", rule_text
        )
        for match in for_all_matches:
            items = match.count(",") + 1
            if items > 20:
                result.issues.append(ValidationIssue(
                    severity="warning",
                    message=f"'for all' loop over {items} items may be slow",
                    suggestion="Consider using 'for any' or reducing items",
                ))
                perf_issues += 1

        # Rate performance
        if perf_issues == 0:
            result.performance_rating = "good"
        elif perf_issues <= 2:
            result.performance_rating = "acceptable"
        else:
            result.performance_rating = "poor"

    def _check_false_positives(self, rule_text: str, result: ValidationResult) -> None:
        """Estimate false positive risk."""
        fp_score = 0

        for pattern, message in FP_INDICATORS:
            matches = re.findall(pattern, rule_text)
            if matches:
                result.issues.append(ValidationIssue(
                    severity="info",
                    message=f"FP risk: {message}",
                    suggestion="Consider making string patterns more specific",
                ))
                fp_score += len(matches)

        # Short strings without other constraints
        short_strings = re.findall(r'\$\w+\s*=\s*"(.{1,4})"\s', rule_text)
        fp_score += len(short_strings) * 2

        # Check condition strength
        cond_match = re.search(r"condition:\s*(.+?)(?:\}|$)", rule_text, re.DOTALL)
        if cond_match:
            cond = cond_match.group(1).strip()
            # Only string matching without filesize/magic
            if "filesize" not in cond and "uint" not in cond and "int" not in cond:
                fp_score += 3
                result.issues.append(ValidationIssue(
                    severity="info",
                    message="Condition lacks file type or size checks",
                    suggestion="Add uint16(0) == 0x5A4D or filesize constraint",
                ))

        if fp_score <= 1:
            result.fp_risk = "low"
        elif fp_score <= 4:
            result.fp_risk = "medium"
        else:
            result.fp_risk = "high"

    def _check_meta_quality(self, rule_text: str, result: ValidationResult) -> None:
        """Check meta section for required fields."""
        if not result.has_meta:
            return

        meta_match = re.search(
            r"meta\s*:\s*(.*?)(?:strings|condition|\})",
            rule_text,
            re.DOTALL,
        )
        if not meta_match:
            return

        meta_text = meta_match.group(1)

        required_fields = ["author", "description", "date"]
        recommended_fields = ["reference", "hash", "sha256", "md5"]

        for f in required_fields:
            if f not in meta_text.lower():
                result.issues.append(ValidationIssue(
                    severity="info",
                    message=f"Meta missing recommended field: {f}",
                    suggestion=f"Add '{f}' to meta section",
                ))

        has_any_recommended = any(
            f in meta_text.lower() for f in recommended_fields
        )
        if not has_any_recommended:
            result.issues.append(ValidationIssue(
                severity="info",
                message="Meta has no reference/hash field",
                suggestion="Add reference URL or sample hash to meta",
            ))

    def _compile_test(self, rule_text: str, result: ValidationResult) -> None:
        """Try to compile the rule using the yara library."""
        if not YARA_AVAILABLE:
            result.issues.append(ValidationIssue(
                severity="info",
                message="yara-python not installed, skipping compile test",
                suggestion="pip install yara-python",
            ))
            return

        try:
            start = time.monotonic()
            yara.compile(source=rule_text)
            elapsed = (time.monotonic() - start) * 1000
            result.compile_time_ms = elapsed

            if elapsed > 1000:
                result.issues.append(ValidationIssue(
                    severity="warning",
                    message=f"Slow compilation: {elapsed:.0f}ms",
                    suggestion="Consider simplifying regex patterns",
                ))
        except yara.SyntaxError as exc:
            result.is_valid = False
            result.issues.append(ValidationIssue(
                severity="error",
                message=f"YARA syntax error: {exc}",
                suggestion="Fix the syntax error and re-validate",
            ))
        except yara.Error as exc:
            result.is_valid = False
            result.issues.append(ValidationIssue(
                severity="error",
                message=f"YARA error: {exc}",
            ))

    def _test_against_corpus(
        self, rule_text: str, result: ValidationResult
    ) -> None:
        """Test the rule against a benign file corpus for false positives."""
        if not YARA_AVAILABLE or not self.benign_corpus_path:
            return

        corpus_path = Path(self.benign_corpus_path)
        if not corpus_path.is_dir():
            return

        if self._benign_files is None:
            self._benign_files = [
                str(f)
                for f in corpus_path.rglob("*")
                if f.is_file() and f.stat().st_size < 50_000_000
            ]

        try:
            compiled = yara.compile(source=rule_text)
        except yara.Error:
            return

        fp_count = 0
        tested = 0
        fp_files = []

        for fp in self._benign_files[:500]:
            try:
                matches = compiled.match(filepath=fp)
                tested += 1
                if matches:
                    fp_count += 1
                    fp_files.append(fp)
            except (yara.Error, OSError):
                continue

        if fp_count > 0:
            result.issues.append(ValidationIssue(
                severity="warning",
                message=(
                    f"False positives: {fp_count}/{tested} benign files matched"
                ),
                suggestion=(
                    f"Rule triggered on: {', '.join(fp_files[:3])}. "
                    "Add more specific conditions."
                ),
            ))

    def _compute_quality_score(self, result: ValidationResult) -> float:
        """Compute overall quality score (0-100)."""
        score = 100.0

        # Errors are fatal
        score -= result.error_count * 30.0

        # Warnings reduce quality
        score -= result.warning_count * 10.0

        # Info issues have minor impact
        info_count = sum(1 for i in result.issues if i.severity == "info")
        score -= info_count * 3.0

        # Bonus for good structure
        if result.has_meta:
            score += 5.0
        if result.has_condition:
            score += 5.0

        # Performance bonus
        if result.performance_rating == "good":
            score += 5.0
        elif result.performance_rating == "poor":
            score -= 10.0

        # FP risk penalty
        if result.fp_risk == "high":
            score -= 15.0
        elif result.fp_risk == "medium":
            score -= 5.0

        # String count bonus (having strings is good)
        if 3 <= result.string_count <= 30:
            score += 5.0

        return max(0.0, min(100.0, score))
