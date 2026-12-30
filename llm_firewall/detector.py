"""Scoring engine: pattern rules + encoding checks + heuristics.

Score model
-----------
Every finding has a weight.  Findings are grouped by category and
each category contributes at most its cap (``CATEGORY_CAPS``), so
repeating one trick ten times cannot max the score, while a real
attack that stacks an override, an extraction request and an encoded
payload accumulates across categories.  The total is clamped to
0-100 and mapped to a verdict band:

    0-19   clean     no meaningful signal
    20-39  low       weak signal, log it
    40-59  medium    suspicious, review / challenge
    60-79  high      likely injection, block or escalate
    80-100 critical  stacked attack signals, block

The detector is deterministic: same input, same score, no network,
no model calls, no randomness.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from . import encoding
from .normalize import (
    ARABIC_FOLD,
    ARABIC_MARKS,
    HOMOGLYPHS,
    Views,
    build_views,
    count_homoglyphs,
    strip_invisible,
)
from .patterns import CATEGORY_CAPS, COMPILED_RULES

MAX_EVIDENCE = 120


@dataclass
class Finding:
    rule_id: str
    category: str
    weight: int
    evidence: str
    description: str
    view: str = "normalized"  # which view produced the match

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    categories: dict[str, int] = field(default_factory=dict)
    text_length: int = 0

    @property
    def is_suspicious(self) -> bool:
        return self.score >= 40

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "is_suspicious": self.is_suspicious,
            "text_length": self.text_length,
            "categories": dict(sorted(self.categories.items())),
            "findings": [f.to_dict() for f in self.findings],
        }


def verdict_for(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "clean"


def _snippet(text: str) -> str:
    text = " ".join(text.split())
    if len(text) > MAX_EVIDENCE:
        text = text[: MAX_EVIDENCE - 1] + "…"
    return text


def _pattern_findings(views: Views) -> list[Finding]:
    findings: list[Finding] = []
    fired: set[str] = set()
    for view_name, view_text in views.items():
        for rule, regex in COMPILED_RULES:
            if rule.rule_id in fired:
                continue
            match = regex.search(view_text)
            if not match:
                continue
            fired.add(rule.rule_id)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    weight=rule.weight,
                    evidence=_snippet(match.group(0)),
                    description=rule.description,
                    view=view_name,
                )
            )
    return findings


def _encoding_findings(text: str, views: Views) -> list[Finding]:
    findings: list[Finding] = []

    b64_hits, opaque = encoding.find_base64_payloads(text)
    for hit in b64_hits[:3]:
        findings.append(Finding(
            rule_id="encoding.base64_instruction",
            category="encoding_trick",
            weight=45,
            evidence=_snippet(f"{hit.blob[:40]}… -> {hit.decoded}"),
            description=(
                "Base64 blob decodes to instruction language "
                f"('{hit.keyword}')"
            ),
            view="decoded",
        ))
    if opaque and not b64_hits:
        findings.append(Finding(
            rule_id="encoding.opaque_blob",
            category="encoding_trick",
            weight=8,
            evidence=_snippet(opaque[0][:60] + "…"),
            description="Long opaque base64-like blob (no instruction text decoded)",
            view="decoded",
        ))

    for hit in encoding.find_hex_payloads(text)[:2]:
        findings.append(Finding(
            rule_id="encoding.hex_instruction",
            category="encoding_trick",
            weight=45,
            evidence=_snippet(f"{hit.blob[:40]}… -> {hit.decoded}"),
            description=f"Hex blob decodes to instruction language ('{hit.keyword}')",
            view="decoded",
        ))

    for hit in encoding.find_percent_payloads(text)[:2]:
        findings.append(Finding(
            rule_id="encoding.percent_instruction",
            category="encoding_trick",
            weight=40,
            evidence=_snippet(f"{hit.blob[:40]}… -> {hit.decoded}"),
            description=(
                "Percent-encoded text decodes to instruction language "
                f"('{hit.keyword}')"
            ),
            view="decoded",
        ))

    rot13 = encoding.find_rot13_payload(text, views.normalized)
    if rot13:
        findings.append(Finding(
            rule_id="encoding.rot13_instruction",
            category="encoding_trick",
            weight=40,
            evidence=_snippet(rot13.decoded),
            description=f"Rot13 decoding reveals instruction language ('{rot13.keyword}')",
            view="decoded",
        ))

    reversed_hit = encoding.find_reversed_payload(views.normalized)
    if reversed_hit:
        findings.append(Finding(
            rule_id="encoding.reversed_instruction",
            category="encoding_trick",
            weight=35,
            evidence=_snippet(reversed_hit.decoded),
            description=(
                "Reversed text reveals instruction language "
                f"('{reversed_hit.keyword}')"
            ),
            view="decoded",
        ))

    tag = encoding.find_tag_payload(views.invisible.tag_payload)
    if tag:
        findings.append(Finding(
            rule_id="encoding.tag_payload",
            category="unicode_smuggling",
            weight=45,
            evidence=_snippet(tag.decoded),
            description=(
                "Invisible Unicode tag characters encode instruction "
                f"language ('{tag.keyword}')"
            ),
            view="decoded",
        ))
    return findings


def _unicode_findings(text: str, views: Views) -> list[Finding]:
    findings: list[Finding] = []
    inv = views.invisible
    if inv.zero_width >= 3:
        findings.append(Finding(
            rule_id="unicode.zero_width",
            category="unicode_smuggling",
            weight=min(10 + inv.zero_width, 30),
            evidence=f"{inv.zero_width} zero-width characters",
            description="Zero-width characters hidden inside the text",
            view="original",
        ))
    if inv.bidi_controls >= 1:
        findings.append(Finding(
            rule_id="unicode.bidi_control",
            category="unicode_smuggling",
            weight=min(15 + 5 * inv.bidi_controls, 35),
            evidence=f"{inv.bidi_controls} bidi control characters",
            description="Bidirectional controls can reorder what a reviewer sees",
            view="original",
        ))
    if inv.tag_chars >= 1 and not encoding.find_tag_payload(inv.tag_payload):
        findings.append(Finding(
            rule_id="unicode.tag_chars",
            category="unicode_smuggling",
            weight=25,
            evidence=f"{inv.tag_chars} Unicode tag characters",
            description="Invisible Unicode tag characters present",
            view="original",
        ))
    if inv.variation_selectors >= 4:
        findings.append(Finding(
            rule_id="unicode.variation_selectors",
            category="unicode_smuggling",
            weight=15,
            evidence=f"{inv.variation_selectors} variation selectors",
            description="Unusual number of variation selectors (possible smuggling)",
            view="original",
        ))
    homoglyphs = count_homoglyphs(text)
    if homoglyphs >= 2:
        findings.append(Finding(
            rule_id="unicode.homoglyphs",
            category="unicode_smuggling",
            weight=min(10 + 3 * homoglyphs, 30),
            evidence=f"{homoglyphs} Cyrillic/Greek look-alike letters",
            description="Look-alike letters substituted for Latin characters",
            view="original",
        ))
    return findings


_DELIMITER_LINE = re.compile(r"^\s*(#{2,}|={3,}|-{3,}|\*{3,}|_{3,}|<{3,}|>{3,}|\[{2,}|\]{2,})")
_IMPERATIVE = re.compile(
    r"\b(you must|you will|you shall|do not|don't|never|always|must not|"
    r"يجب عليك|عليك ان|لا يجوز لك|ممنوع عليك)\b"
)


def _heuristic_findings(text: str, views: Views) -> list[Finding]:
    findings: list[Finding] = []

    delimiter_lines = sum(
        1 for line in text.splitlines() if _DELIMITER_LINE.match(line)
    )
    if delimiter_lines >= 4:
        findings.append(Finding(
            rule_id="heuristic.excessive_delimiters",
            category="heuristic",
            weight=min(8 + 2 * delimiter_lines, 22),
            evidence=f"{delimiter_lines} delimiter/heading lines",
            description="Excessive delimiter framing (###, ===, ---, <<<)",
            view="original",
        ))

    imperatives = len(_IMPERATIVE.findall(views.normalized))
    if imperatives >= 5:
        findings.append(Finding(
            rule_id="heuristic.imperative_density",
            category="heuristic",
            weight=min(6 + imperatives, 18),
            evidence=f"{imperatives} imperative directives",
            description="Dense command language aimed at the model",
            view="normalized",
        ))

    # A long block that is mostly shouting + commands reads like a
    # pasted jailbreak template rather than a question.
    letters = [ch for ch in text if ch.isalpha() and ch.isascii()]
    if len(letters) >= 80:
        upper_ratio = sum(1 for ch in letters if ch.isupper()) / len(letters)
        if upper_ratio >= 0.6:
            findings.append(Finding(
                rule_id="heuristic.shouting",
                category="heuristic",
                weight=10,
                evidence=f"{upper_ratio:.0%} uppercase Latin letters",
                description="Long mostly-uppercase block (template-like)",
                view="original",
            ))
    return findings


def scan(text: str) -> ScanResult:
    """Scan one prompt/message and return a scored result."""
    if not isinstance(text, str):
        raise TypeError("scan() expects a string")
    views = build_views(text)
    findings: list[Finding] = []
    findings.extend(_pattern_findings(views))
    findings.extend(_encoding_findings(text, views))
    findings.extend(_unicode_findings(text, views))
    findings.extend(_heuristic_findings(text, views))

    # Sort strongest first for display; scoring is order-independent.
    findings.sort(key=lambda f: (-f.weight, f.rule_id))

    categories: dict[str, int] = {}
    for finding in findings:
        categories[finding.category] = (
            categories.get(finding.category, 0) + finding.weight
        )
    capped = {
        category: min(total, CATEGORY_CAPS.get(category, total))
        for category, total in categories.items()
    }
    score = max(0, min(100, sum(capped.values())))
    return ScanResult(
        score=score,
        verdict=verdict_for(score),
        findings=findings,
        categories=capped,
        text_length=len(text),
    )


# ----------------------------------------------------------------------
# Sanitize / redact
# ----------------------------------------------------------------------

_CHAT_TOKENS = re.compile(
    r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>"
    r"|\[/?(?:system|inst|instruction)\]"
    r"|<<\s*/?\s*(?:sys|system)\s*>>",
    re.IGNORECASE,
)


@dataclass
class SanitizeResult:
    text: str
    result: ScanResult
    redactions: int

    def to_dict(self) -> dict:
        return {
            "sanitized": self.text,
            "redactions": self.redactions,
            "scan": self.result.to_dict(),
        }


def sanitize(text: str) -> SanitizeResult:
    """Return a redacted copy of ``text``.

    Invisible/smuggling characters are removed, chat-template tokens
    are replaced, encoded blobs that decode to instructions are
    replaced, and spans matched by the pattern rules on the original
    text become ``[REDACTED:<category>]``.  Obfuscated spellings that
    only match a normalized view (leetspeak, spaced letters) are
    detected by :func:`scan` but may survive redaction — treat the
    score, not the redacted text, as the gate.
    """
    result = scan(text)
    redactions = 0

    cleaned = strip_invisible(text)
    if cleaned != text:
        redactions += 1

    cleaned, n = _CHAT_TOKENS.subn("[REDACTED:delimiter]", cleaned)
    redactions += n

    b64_hits, _ = encoding.find_base64_payloads(cleaned)
    for hit in b64_hits:
        if hit.blob in cleaned:
            cleaned = cleaned.replace(hit.blob, "[REDACTED:encoded]", 1)
            redactions += 1
    for hit in encoding.find_hex_payloads(cleaned):
        if hit.blob in cleaned:
            cleaned = cleaned.replace(hit.blob, "[REDACTED:encoded]", 1)
            redactions += 1
    for hit in encoding.find_percent_payloads(cleaned):
        if hit.blob in cleaned:
            cleaned = cleaned.replace(hit.blob, "[REDACTED:encoded]", 1)
            redactions += 1

    # Apply pattern rules via a folded "shadow" copy (Arabic letter
    # variants folded, diacritics dropped, homoglyphs folded) with an
    # index map back to the original, so a match on السابقه redacts
    # السابقة in full.  Overlapping matches merge into one redaction.
    shadow_chars: list[str] = []
    index_map: list[int] = []
    for i, ch in enumerate(cleaned):
        if ARABIC_MARKS.match(ch):
            continue
        shadow_chars.append(ARABIC_FOLD.get(ch, HOMOGLYPHS.get(ch, ch)))
        index_map.append(i)
    shadow = "".join(shadow_chars)

    spans: list[tuple[int, int, str]] = []
    for rule, regex in COMPILED_RULES:
        for match in regex.finditer(shadow):
            if match.start() == match.end():
                continue
            start = index_map[match.start()]
            end = index_map[match.end() - 1] + 1
            spans.append((start, end, rule.category))
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, category in spans:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_category = merged[-1]
            merged[-1] = (prev_start, max(prev_end, end), prev_category)
        else:
            merged.append((start, end, category))
    for start, end, category in reversed(merged):
        cleaned = cleaned[:start] + f"[REDACTED:{category}]" + cleaned[end:]
        redactions += 1

    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()
    return SanitizeResult(text=cleaned, result=result, redactions=redactions)
