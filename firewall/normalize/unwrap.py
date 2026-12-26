from __future__ import annotations

import base64
import quopri
import re
from collections import deque
from urllib.parse import unquote

B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
B32_CHARS_RE = re.compile(r"^[A-Za-z2-7=]+$")
HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]+$")
SPLIT_RE = re.compile(r'[\s"\',./:\[\]\\]+')


def _is_readable(text: str) -> bool:
    return bool(text) and all(ch.isprintable() or ch in "\n\r\t" for ch in text)


def _try_decode_bytes(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _is_readable(decoded) else None


def _try_base64(token: str) -> str | None:
    if len(token) < 8 or not B64_CHARS_RE.match(token):
        return None
    padded = token + "=" * (-len(token) % 4)
    try:
        return _try_decode_bytes(base64.urlsafe_b64decode(padded))
    except Exception:
        return None


def _try_base32(token: str) -> str | None:
    if len(token) < 8 or not B32_CHARS_RE.match(token):
        return None
    padded = token.upper() + "=" * (-len(token) % 8)
    try:
        return _try_decode_bytes(base64.b32decode(padded))
    except Exception:
        return None


def _try_base85(token: str) -> str | None:
    # Catches Base85-encoded secrets (fixes the gap in Issue #465)
    if len(token) < 5:
        return None
    try:
        return _try_decode_bytes(base64.b85decode(token.encode("ascii")))
    except Exception:
        return None


def _try_hex(token: str) -> str | None:
    if len(token) < 8 or len(token) % 2 != 0 or not HEX_CHARS_RE.match(token):
        return None
    try:
        return _try_decode_bytes(bytes.fromhex(token))
    except Exception:
        return None


def _candidate_tokens(text: str) -> set[str]:
    tokens: set[str] = {text.strip()}
    for part in text.split():
        tokens.add(part)
        tokens.add(part.strip("\"'.,:;()[]{}"))
    for part in SPLIT_RE.split(text):
        if part:
            tokens.add(part)
    return {t for t in tokens if t}


def _decode_once(text: str) -> list[str]:
    results: list[str] = []

    # Full-text decoders: URL percent-encoding and quoted-printable
    url_decoded = unquote(text)
    if url_decoded != text and _is_readable(url_decoded):
        results.append(url_decoded)

    try:
        qp_decoded = _try_decode_bytes(
            quopri.decodestring(text.encode("utf-8", errors="ignore"))
        )
        if qp_decoded and qp_decoded != text:
            results.append(qp_decoded)
    except Exception:
        pass

    # Token-level decoders: Base64, Base32, Base85, Hex
    for token in _candidate_tokens(text):
        for decoder in (_try_base64, _try_base32, _try_base85, _try_hex):
            decoded = decoder(token)
            if decoded and decoded != token:
                results.append(decoded)

    return results


def unwrap_encodings(
    text: str, max_depth: int = 3, max_results: int = 100
) -> list[str]:
    """Return the original text plus any decoded versions up to max_depth layers."""
    seen: set[str] = {text}
    ordered: list[str] = [text]
    queue: deque[tuple[str, int]] = deque([(text, 0)])

    while queue and len(ordered) < max_results:
        current, depth = queue.popleft()
        if depth >= max_depth:
            continue

        for decoded in _decode_once(current):
            if decoded not in seen:
                seen.add(decoded)
                ordered.append(decoded)
                queue.append((decoded, depth + 1))
                if len(ordered) >= max_results:
                    break

    return ordered