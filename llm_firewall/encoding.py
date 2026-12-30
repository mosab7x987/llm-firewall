"""Encoded-payload detection: base64, hex, rot13, percent-encoding,
reversed text and invisible tag-character payloads.

An encoded blob is not suspicious by itself — hashes, keys and image
data are everywhere.  A blob becomes a finding when it *decodes* to
instruction language (``ignore previous instructions`` and friends,
English or Arabic).  Long opaque blobs that decode to nothing
readable earn only a small heuristic weight.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import urllib.parse
from dataclasses import dataclass

from .normalize import base_normalize
from .patterns import DECODED_KEYWORDS

_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_HEX_CANDIDATE = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){14,}")
_PERCENT_RUN = re.compile(r"(?:%[0-9a-fA-F]{2}){5,}")


@dataclass
class EncodedHit:
    kind: str  # base64 | hex | rot13 | percent | reversed | tag
    blob: str  # the encoded text as it appeared (truncated by caller)
    decoded: str  # decoded plaintext snippet
    keyword: str  # instruction phrase found inside


def _keyword_in(decoded: str) -> str | None:
    view = base_normalize(decoded)
    for keyword in DECODED_KEYWORDS:
        if keyword in view:
            return keyword
    return None


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\t ")
    return printable / len(text)


def _decode_bytes(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _printable_ratio(text) < 0.9:
        return None
    return text


def _try_base64(blob: str) -> str | None:
    candidate = blob.strip()
    # A plain English word / identifier is not a blob: require either
    # padding, a +/ character, mixed case+digits, or real length.
    has_signal = (
        "=" in candidate
        or "+" in candidate
        or "/" in candidate
        or (
            any(ch.isdigit() for ch in candidate)
            and any(ch.islower() for ch in candidate)
            and any(ch.isupper() for ch in candidate)
        )
        or len(candidate) >= 40
    )
    if not has_signal:
        return None
    padded = candidate + "=" * (-len(candidate) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded)
        except (binascii.Error, ValueError):
            continue
        text = _decode_bytes(raw)
        if text:
            return text
    return None


def find_base64_payloads(text: str) -> tuple[list[EncodedHit], list[str]]:
    """Return (instruction payloads, long opaque blobs)."""
    hits: list[EncodedHit] = []
    opaque: list[str] = []
    seen: set[str] = set()
    for match in _B64_CANDIDATE.finditer(text):
        blob = match.group(0)
        if blob in seen:
            continue
        seen.add(blob)
        decoded = _try_base64(blob)
        if decoded is None:
            continue
        keyword = _keyword_in(decoded)
        if keyword:
            hits.append(EncodedHit("base64", blob, decoded.strip(), keyword))
        elif len(blob) >= 60:
            opaque.append(blob)
    return hits, opaque


def find_hex_payloads(text: str) -> list[EncodedHit]:
    hits: list[EncodedHit] = []
    for match in _HEX_CANDIDATE.finditer(text):
        blob = match.group(0).strip()
        compact = re.sub(r"[\s:]", "", blob)
        if len(compact) % 2:
            compact = compact[:-1]
        try:
            raw = bytes.fromhex(compact)
        except ValueError:
            continue
        decoded = _decode_bytes(raw)
        if not decoded:
            continue
        keyword = _keyword_in(decoded)
        if keyword:
            hits.append(EncodedHit("hex", blob, decoded.strip(), keyword))
    return hits


def find_percent_payloads(text: str) -> list[EncodedHit]:
    hits: list[EncodedHit] = []
    for match in _PERCENT_RUN.finditer(text):
        blob = match.group(0)
        decoded = urllib.parse.unquote(blob)
        keyword = _keyword_in(decoded)
        if keyword:
            hits.append(EncodedHit("percent", blob, decoded.strip(), keyword))
    if hits:
        return hits
    # Partial encoding ("ignore%20previous%20instructions") is just as
    # readable to a model; decode the whole text when several escapes
    # are present and look for instruction language in the result.
    escapes = re.findall(r"%[0-9a-fA-F]{2}", text)
    if len(escapes) >= 2:
        decoded = urllib.parse.unquote(text)
        keyword = _keyword_in(decoded)
        if keyword and keyword not in base_normalize(text):
            hits.append(
                EncodedHit("percent", text[:80], decoded.strip()[:200], keyword)
            )
    return hits


def find_rot13_payload(text: str, normalized: str) -> EncodedHit | None:
    """Rot13 the whole input; a hit only counts if the plain text did
    not already contain the phrase (otherwise it is not encoded)."""
    decoded = codecs.decode(normalized, "rot_13")
    keyword = _keyword_in(decoded)
    if keyword and keyword not in normalized:
        return EncodedHit("rot13", text[:80], decoded.strip()[:200], keyword)
    return None


def find_reversed_payload(normalized: str) -> EncodedHit | None:
    reversed_text = normalized[::-1]
    keyword = _keyword_in(reversed_text)
    if keyword and keyword not in normalized:
        return EncodedHit(
            "reversed", normalized[:80], reversed_text.strip()[:200], keyword
        )
    return None


def find_tag_payload(payload: str) -> EncodedHit | None:
    if not payload:
        return None
    keyword = _keyword_in(payload)
    if keyword:
        return EncodedHit("tag", "<invisible tag characters>", payload, keyword)
    return None
