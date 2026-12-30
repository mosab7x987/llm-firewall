# Changelog

## 1.0.0

- First release: Arabic + English prompt-injection / jailbreak detector.
- Pattern rules for instruction override, system-prompt extraction,
  role-play jailbreaks, credential extraction, authority impersonation
  and delimiter framing, with per-category score caps and verdict
  bands (clean / low / medium / high / critical).
- Normalized matching views: Arabic letter folding + diacritic/tatweel
  stripping, leetspeak, spaced letters, homoglyph folding.
- Encoding-trick detection: base64, hex, rot13, percent-encoding,
  reversed text and Unicode tag-character payloads that decode to
  instruction language; zero-width / bidi / variation-selector
  smuggling signals.
- Sanitize/redact mode and a CLI (`scan` / `sanitize`, `--json`,
  `--file`, stdin, `--fail-on`) with verdict-band exit codes.
- 81 unit tests over attack and benign corpora. Stdlib only.
