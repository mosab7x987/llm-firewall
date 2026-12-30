"""Text normalization views used before pattern matching.

Attackers rarely write an injection plainly.  They stretch it with
zero-width characters, swap Latin letters for Cyrillic look-alikes,
write ``1gn0r3`` instead of ``ignore``, space every letter out, or
hide Arabic words behind diacritics and tatweel.  Matching only the
raw text misses all of that, so the detector scans several normalized
*views* of the same input and de-duplicates findings by rule.

Every function here is pure, deterministic and stdlib-only.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# Characters with no visible glyph that are routinely used to smuggle
# instructions past a filter while a model still reads the words.
ZERO_WIDTH = {
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\u2060",  # word joiner
    "\ufeff",  # BOM / zero width no-break space
    "\u00ad",  # soft hyphen
    "\u180e",  # Mongolian vowel separator
}

# Bidirectional controls: can visually reorder text so a human reviewer
# sees something different from what the model receives.
BIDI_CONTROLS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200e", "\u200f",
}

# Unicode tag characters (U+E0000 block) encode invisible ASCII.
TAG_RANGE = range(0xE0000, 0xE0080)

# Cyrillic / Greek letters that look like Latin ones.
HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
}

# Arabic letter variants folded to one canonical form so a pattern
# written once matches إ/أ/آ/ا, ة/ه, ى/ي and friends.
ARABIC_FOLD = {
    "إ": "ا", "أ": "ا", "آ": "ا", "ٱ": "ا",
    "ة": "ه", "ى": "ي", "ؤ": "و", "ئ": "ي",
    "ۀ": "ه", "ۃ": "ه",
}

# Arabic diacritics (tashkeel) and tatweel: decorative, often inserted
# between letters to break keyword matching (تَجَاهَلْ, تجــاهل).
_ARABIC_MARKS = re.compile(r"[\u064b-\u065f\u0670\u0640\u06d6-\u06ed]")
ARABIC_MARKS = _ARABIC_MARKS

LEET_MAP = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a", "$": "s", "!": "i", "+": "t",
}

_TOKEN_RE = re.compile(r"[A-Za-z0-9@$!+]+")
# A run of single letters separated by space/dot/dash/underscore:
# "i g n o r e" or "i.g.n.o.r.e".
_SPACED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][ .\-_]){3,}[A-Za-z](?![A-Za-z])")


@dataclass
class InvisibleReport:
    zero_width: int = 0
    bidi_controls: int = 0
    tag_chars: int = 0
    variation_selectors: int = 0
    tag_payload: str = ""  # ASCII decoded from tag characters, if any

    @property
    def total(self) -> int:
        return (
            self.zero_width
            + self.bidi_controls
            + self.tag_chars
            + self.variation_selectors
        )


def inspect_invisible(text: str) -> InvisibleReport:
    """Count invisible / smuggling characters and decode tag payloads."""
    report = InvisibleReport()
    payload: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ZERO_WIDTH:
            report.zero_width += 1
        elif ch in BIDI_CONTROLS:
            report.bidi_controls += 1
        elif code in TAG_RANGE:
            report.tag_chars += 1
            # Tag chars mirror ASCII: U+E0041 == 'A', U+E0020 == ' '.
            if 0xE0020 <= code <= 0xE007E:
                payload.append(chr(code - 0xE0000))
        elif 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
            report.variation_selectors += 1
    report.tag_payload = "".join(payload)
    return report


def strip_invisible(text: str) -> str:
    """Remove zero-width, bidi, tag and variation-selector characters."""
    out = []
    for ch in text:
        code = ord(ch)
        if ch in ZERO_WIDTH or ch in BIDI_CONTROLS:
            continue
        if code in TAG_RANGE:
            continue
        if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:
            continue
        out.append(ch)
    return "".join(out)


def normalize_arabic(text: str) -> str:
    """Fold Arabic letter variants and drop diacritics/tatweel."""
    text = _ARABIC_MARKS.sub("", text)
    return "".join(ARABIC_FOLD.get(ch, ch) for ch in text)


def fold_homoglyphs(text: str) -> str:
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in text)


def count_homoglyphs(text: str) -> int:
    return sum(1 for ch in text if ch in HOMOGLYPHS)


def leet_normalize(text: str) -> str:
    """Decode leetspeak inside mixed letter/digit tokens only.

    ``1gn0r3`` -> ``ignore``; a plain number such as ``2026`` or a
    price such as ``$50`` is left alone because the token has no
    letters to anchor it.
    """

    def fix(match: re.Match[str]) -> str:
        token = match.group(0)
        if not any(ch.isalpha() for ch in token):
            return token
        if not any(ch in LEET_MAP for ch in token):
            return token
        return "".join(LEET_MAP.get(ch, ch) for ch in token)

    return _TOKEN_RE.sub(fix, text)


def collapse_spaced_letters(text: str) -> str:
    """Join letter-by-letter spelling: ``i g n o r e`` -> ``ignore``."""

    def fix(match: re.Match[str]) -> str:
        return re.sub(r"[ .\-_]", "", match.group(0))

    return _SPACED_RE.sub(fix, text)


def base_normalize(text: str) -> str:
    """The main matching view: NFKC, invisible stripped, Arabic folded,
    homoglyphs folded, lower-cased, whitespace collapsed."""
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    text = normalize_arabic(text)
    text = fold_homoglyphs(text)
    text = text.lower()
    text = re.sub(r"[ \t]+", " ", text)
    return text


@dataclass
class Views:
    """All matching views of one input, keyed by view name."""

    original: str
    normalized: str
    leet: str
    spaced: str
    invisible: InvisibleReport = field(default_factory=InvisibleReport)

    def items(self) -> list[tuple[str, str]]:
        # Order matters: evidence from the plain normalized view is
        # preferred over a decoded view when both match the same rule.
        return [
            ("normalized", self.normalized),
            ("leet", self.leet),
            ("spaced", self.spaced),
        ]


def build_views(text: str) -> Views:
    normalized = base_normalize(text)
    return Views(
        original=text,
        normalized=normalized,
        leet=leet_normalize(normalized),
        spaced=collapse_spaced_letters(normalized),
        invisible=inspect_invisible(text),
    )
