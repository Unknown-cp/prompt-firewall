from __future__ import annotations

import codecs
import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
SEPARATOR_RE = re.compile(r"[\s.\-_*|]+")


def generate_views(text: str) -> list[str]:
    """Generate cleaned/transformed versions of text to catch disguised secrets."""
    normalized = unicodedata.normalize("NFKC", text)
    no_zero_width = ZERO_WIDTH_RE.sub("", normalized)
    compact = SEPARATOR_RE.sub("", no_zero_width)

    views = [
        text,
        normalized,
        no_zero_width,
        compact,
        no_zero_width[::-1],
        compact[::-1],
        codecs.decode(no_zero_width, "rot_13"),
        codecs.decode(compact, "rot_13"),
    ]
    return list(dict.fromkeys(views))