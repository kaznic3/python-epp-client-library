"""Cyrillic to Latin transliteration required by the registry (Java ``Transliterator``).

Every text field of a contact except the ``loc`` postal form must be Latin (appendix 1, files
translit_ru.txt and translit_kk.txt, release 01.06.2026).

Russian rules: one table; multi-letter outputs (Zh, Kh, Ts, Ch, Sh, Shch, Iu, Ia) keep an upper
case only on their first letter, so ``"ЖАННА"`` becomes ``"ZhANNA"``. Kazakh rules: the table
includes the Kazakh letters and, before the table is applied, «дж» becomes «ж», the «и» of
«ия»/«ию» is dropped (its case moves to the next letter: ``"МАРИЯ"`` -> ``"MARİa"``), and the
doubled consonants «мм», «нн», «лл» are reduced to one letter. Ь and Ъ are removed by both tables;
characters outside the tables (Latin letters, digits, punctuation) are kept.

The Unicode script ranges below were dumped from ``Character.UnicodeScript`` of Java 25 so that
:func:`is_latin` and :func:`contains_cyrillic` agree with the Java library.
"""

from __future__ import annotations

from bisect import bisect_right
from enum import Enum

__all__ = [
    "Language",
    "Transliterator",
    "contains_cyrillic",
    "detect",
    "is_latin",
    "transliterate",
]


class Language(Enum):
    """Transliteration table to apply."""

    RU = "RU"
    """Russian table (translit_ru.txt)."""
    KK = "KK"
    """Kazakh table with its pre-processing rules (translit_kk.txt)."""


_RU: dict[str, str] = {
    "а": "a",
    "б": "b",
    "в": "v",
    "г": "g",
    "д": "d",
    "е": "e",
    "ё": "e",
    "ж": "zh",
    "з": "z",
    "и": "i",
    "й": "i",
    "к": "k",
    "л": "l",
    "м": "m",
    "н": "n",
    "о": "o",
    "п": "p",
    "р": "r",
    "с": "s",
    "т": "t",
    "у": "u",
    "ф": "f",
    "х": "kh",
    "ц": "ts",
    "ч": "ch",
    "ш": "sh",
    "щ": "shch",
    "ы": "y",
    "э": "e",
    "ю": "iu",
    "я": "ia",
    "ь": "",
    "ъ": "",
}

# Lower-case outputs; the upper-case forms are listed in _KK_UPPER where special.
_KK: dict[str, str] = {
    "ә": "ä",
    "ғ": "ğ",
    "қ": "q",
    "ң": "ñ",
    "ө": "ö",
    "ұ": "ū",
    "ү": "ü",
    "і": "ı",
    "һ": "h",
    "а": "a",
    "б": "b",
    "в": "v",
    "г": "g",
    "д": "d",
    "е": "e",
    "ё": "ö",
    "ж": "j",
    "з": "z",
    "и": "i",
    "й": "i",
    "к": "k",
    "л": "l",
    "м": "m",
    "н": "n",
    "о": "o",
    "п": "p",
    "р": "r",
    "с": "s",
    "т": "t",
    "у": "u",
    "ф": "f",
    "х": "h",
    "ц": "s",
    "ч": "ch",
    "ш": "ş",
    "щ": "ş",
    "ы": "y",
    "э": "e",
    "ю": "iu",
    "я": "ia",
    "ь": "",
    "ъ": "",
}

# Kazakh upper-case forms that are not a plain capitalisation (І→I, И/Й→İ, Ю→İu, Я→İa).
_KK_UPPER: dict[str, str] = {"і": "I", "и": "İ", "й": "İ", "ю": "İu", "я": "İa"}

_KAZAKH_LETTERS = frozenset("әғқңөұүһіӘҒҚҢӨҰҮҺІ")

# Character.UnicodeScript.LATIN / CYRILLIC of Java 25 as inclusive code point ranges.
_LATIN_RANGES: tuple[tuple[int, int], ...] = (
    (0x0041, 0x005A), (0x0061, 0x007A), (0x00AA, 0x00AA), (0x00BA, 0x00BA),
    (0x00C0, 0x00D6), (0x00D8, 0x00F6), (0x00F8, 0x02B8), (0x02E0, 0x02E4),
    (0x1D00, 0x1D25), (0x1D2C, 0x1D5C), (0x1D62, 0x1D65), (0x1D6B, 0x1D77),
    (0x1D79, 0x1DBE), (0x1E00, 0x1EFF), (0x2071, 0x2071), (0x207F, 0x207F),
    (0x2090, 0x209C), (0x212A, 0x212B), (0x2132, 0x2132), (0x214E, 0x214E),
    (0x2160, 0x2188), (0x2C60, 0x2C7F), (0xA722, 0xA787), (0xA78B, 0xA7CD),
    (0xA7D0, 0xA7D1), (0xA7D3, 0xA7D3), (0xA7D5, 0xA7DC), (0xA7F2, 0xA7FF),
    (0xAB30, 0xAB5A), (0xAB5C, 0xAB64), (0xAB66, 0xAB69), (0xFB00, 0xFB06),
    (0xFF21, 0xFF3A), (0xFF41, 0xFF5A), (0x10780, 0x10785), (0x10787, 0x107B0),
    (0x107B2, 0x107BA), (0x1DF00, 0x1DF1E), (0x1DF25, 0x1DF2A),
)  # fmt: skip
_CYRILLIC_RANGES: tuple[tuple[int, int], ...] = (
    (0x0400, 0x0484), (0x0487, 0x052F), (0x1C80, 0x1C8A), (0x1D2B, 0x1D2B),
    (0x1D78, 0x1D78), (0x2DE0, 0x2DFF), (0xA640, 0xA69F), (0xFE2E, 0xFE2F),
    (0x1E030, 0x1E06D), (0x1E08F, 0x1E08F),
)  # fmt: skip
_LATIN_STARTS = tuple(start for start, _ in _LATIN_RANGES)
_CYRILLIC_STARTS = tuple(start for start, _ in _CYRILLIC_RANGES)


def _in_ranges(char: str, starts: tuple[int, ...], ranges: tuple[tuple[int, int], ...]) -> bool:
    code = ord(char)
    index = bisect_right(starts, code) - 1
    return index >= 0 and code <= ranges[index][1]


def _is_latin_script(char: str) -> bool:
    return _in_ranges(char, _LATIN_STARTS, _LATIN_RANGES)


def _is_cyrillic_script(char: str) -> bool:
    return _in_ranges(char, _CYRILLIC_STARTS, _CYRILLIC_RANGES)


def _lower(char: str) -> str:
    """``Character.toLowerCase(char)``: a single character, unchanged when Python expands it."""
    lowered = char.lower()
    return lowered if len(lowered) == 1 else char


def _upper(char: str) -> str:
    """``Character.toUpperCase(char)``: a single character, unchanged when Python expands it."""
    raised = char.upper()
    return raised if len(raised) == 1 else char


def _capitalize(value: str) -> str:
    if not value:
        return value
    return _upper(value[0]) + value[1:]


def detect(text: str) -> Language:
    """Kazakh when the text contains a letter specific to the Kazakh alphabet, else Russian."""
    return Language.KK if any(char in _KAZAKH_LETTERS for char in text) else Language.RU


def transliterate(text: str | None, language: Language | None = None) -> str:
    """Transliterates with an explicit table, or the one chosen by :func:`detect`.

    :param text: text to transliterate; ``None`` yields an empty string
    :param language: table to apply; ``None`` detects it from the text
    :returns: Latin text; characters outside the table are kept
    """
    if not text:
        return ""
    if language is None:
        language = detect(text)
    return _kazakh(text) if language is Language.KK else _russian(text)


def contains_cyrillic(text: str | None) -> bool:
    """True when the text has a Cyrillic letter that must be transliterated."""
    return text is not None and any(char.isalpha() and _is_cyrillic_script(char) for char in text)


def is_latin(text: str | None) -> bool:
    """True when every letter of the text is in the Latin script.

    Digits, spaces and punctuation are allowed; letters such as Ä, Ğ, Ñ, Ş, ı that the Kazakh table
    produces are Latin. ``None`` counts as Latin.
    """
    return text is None or all(_is_latin_script(char) for char in text if char.isalpha())


def _russian(text: str) -> str:
    result: list[str] = []
    for source in text:
        mapped = _RU.get(_lower(source))
        if mapped is None:
            result.append(source)
        else:
            result.append(_capitalize(mapped) if source.isupper() else mapped)
    return "".join(result)


def _kazakh(text: str) -> str:
    prepared = _collapse_doubles(_replace_dzh(text))
    result: list[str] = []
    carry_upper = False
    length = len(prepared)
    for index, source in enumerate(prepared):
        lower = _lower(source)
        upper = source.isupper() or carry_upper
        carry_upper = False
        if lower == "и" and index + 1 < length and _lower(prepared[index + 1]) in ("я", "ю"):
            # «ия»/«ию»: drop the «и»; its case moves to the following letter.
            carry_upper = upper
            continue
        mapped = _KK.get(lower)
        if mapped is None:
            result.append(source)
        elif upper:
            special = _KK_UPPER.get(lower)
            result.append(special if special is not None else _capitalize(mapped))
        else:
            result.append(mapped)
    return "".join(result)


def _replace_dzh(text: str) -> str:
    """«дж» (any case) becomes «ж», keeping the case of «д»."""
    result: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        current = text[index]
        if _lower(current) == "д" and index + 1 < length and _lower(text[index + 1]) == "ж":
            result.append("Ж" if current.isupper() else "ж")
            index += 2
        else:
            result.append(current)
            index += 1
    return "".join(result)


def _collapse_doubles(text: str) -> str:
    """«мм», «нн», «лл» (any case) become one letter, keeping the case of the first."""
    result: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        current = text[index]
        lower = _lower(current)
        result.append(current)
        if lower in ("м", "н", "л") and index + 1 < length and _lower(text[index + 1]) == lower:
            index += 1
        index += 1
    return "".join(result)


class Transliterator:
    """Namespace mirroring the Java ``Transliterator`` utility class."""

    __slots__ = ()

    Language = Language
    detect = staticmethod(detect)
    transliterate = staticmethod(transliterate)
    contains_cyrillic = staticmethod(contains_cyrillic)
    is_latin = staticmethod(is_latin)
