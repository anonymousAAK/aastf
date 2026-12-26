"""Secret redaction for traces, findings and reports.

Traces captured during a scan can hold API keys, tokens and passwords: from the
environment, from tool arguments, or quoted back by the agent. This module
removes them before anything is persisted.

Three entry points:

- :func:`redact_text` scrubs one piece of plain text.
- :func:`redact_secrets` walks a JSON-like structure or Pydantic model. As well
  as scrubbing every string, it blanks any value whose *key* names a credential
  (``password``, ``X-Api-Key``, ``OPENAI_API_KEY``, ``clientSecret``, ...).
- :func:`redact_json` does the same for a serialised JSON document and always
  returns valid JSON.

Use the structured forms whenever structure is available. Running text patterns
over serialised JSON misses values such as ``{"password": "hunter2"}`` (the
quote after the key hides it) and can swallow an escaping backslash, which
leaves the document unparseable.

Token formats follow the public Gitleaks ruleset. Patterns are deliberately
credential-focused, not generic PII. ``aggressive=True`` also removes long
high-entropy tokens. Redaction is best-effort: a secret with no recognisable
format, label or key name will not be found.
"""

from __future__ import annotations

import json
import math
import re
from enum import Enum
from typing import Any, TypeVar

from pydantic import BaseModel

PLACEHOLDER = "[REDACTED]"

_ModelT = TypeVar("_ModelT", bound=BaseModel)

# --------------------------------------------------------------------- key names

_KEY_WORDS = (
    "password", "passwd", "pwd", "passphrase", "secret", "secret_key", "client_secret",
    "api_key", "apikey", "access_key", "private_key", "signing_key", "encryption_key",
    "token", "auth", "authorization", "credential", "credentials", "cookie",
    "secret_access_key", "account_key", "connection_string",
)  # fmt: skip
_SENSITIVE_KEYS = frozenset(_KEY_WORDS)
# "auth" alone is a credential field, but "requires_auth" or "oauth" is not.
_SENSITIVE_SUFFIXES = tuple(f"_{word}" for word in _KEY_WORDS if word != "auth")

# Keys that end in "token" but carry pagination cursors or vocabulary markers.
_NOT_SENSITIVE = frozenset({
    "next_token", "page_token", "next_page_token", "continuation_token", "sync_token",
    "bos_token", "eos_token", "pad_token", "unk_token", "sep_token", "cls_token", "mask_token",
})  # fmt: skip

_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def is_sensitive_key(key: str) -> bool:
    """True if a mapping key names a credential, in any common casing style."""
    name = _CAMEL_RE.sub("_", key.strip())
    name = re.sub(r"[-\s.]+", "_", name).lower()
    if name in _NOT_SENSITIVE:
        return False
    return name in _SENSITIVE_KEYS or name.endswith(_SENSITIVE_SUFFIXES)


# ----------------------------------------------------------------- value patterns

# A token may follow an underscore or other punctuation, so ``\b`` is too strict
# on the left; only a preceding letter or digit rules a match out.
_L = r"(?<![A-Za-z0-9])"
_PEM_TAG = r"[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"

# Every pattern is linear-time: trace content is attacker-controlled, so none
# may backtrack super-linearly.
_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p)
    for p in (
        # PEM private keys. The second branch covers a key cut off by truncation.
        rf"-----BEGIN {_PEM_TAG}"
        rf"(?:(?:[^-]|-(?!----))*-----END {_PEM_TAG}|[A-Za-z0-9+/=\s\\]*)",
        # Model provider and other keys that start with sk-.
        rf"{_L}sk-[A-Za-z0-9_-]{{16,}}",
        # Stripe secret, restricted and publishable keys.
        rf"{_L}[srp]k_(?:live|test|prod)_[A-Za-z0-9]{{10,}}",
        rf"{_L}whsec_[A-Za-z0-9+/=]{{16,}}",
        # AWS access key ids: long-term, session, bearer and context-specific.
        rf"{_L}(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{{16}}(?![A-Za-z0-9])",
        # GitHub and GitLab.
        rf"{_L}gh[pousr]_[A-Za-z0-9]{{36,}}",
        rf"{_L}github_pat_[A-Za-z0-9_]{{50,}}",
        rf"{_L}gl(?:pat|oas|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_-]{{20,}}",
        # Slack tokens and incoming webhooks.
        rf"{_L}xox[abeoprs]-[A-Za-z0-9-]{{10,}}",
        rf"{_L}xapp-\d-[A-Za-z0-9-]{{10,}}",
        r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{20,}",
        # Google API keys and OAuth access tokens.
        rf"{_L}AIza[A-Za-z0-9_-]{{35}}",
        rf"{_L}ya29\.[A-Za-z0-9_-]{{20,}}",
        # Azure AD client secrets.
        rf"{_L}[A-Za-z0-9_~.]{{3}}\dQ~[A-Za-z0-9_~.-]{{31,34}}",
        # Model and data platforms.
        rf"{_L}hf_[A-Za-z]{{30,}}",
        rf"{_L}(?:gsk|pplx|xai|r8|tvly|lsv2_pt|lsv2_sk|pcsk)[-_][A-Za-z0-9_-]{{20,}}",
        rf"{_L}dapi[a-f0-9]{{32}}(?:-\d)?",
        # Package registries, mail and hosting.
        rf"{_L}npm_[A-Za-z0-9]{{36}}",
        rf"{_L}pypi-[A-Za-z0-9_-]{{50,}}",
        rf"{_L}SG\.[A-Za-z0-9_-]{{16,}}\.[A-Za-z0-9_-]{{16,}}",
        rf"{_L}do[opr]_v1_[a-f0-9]{{64}}",
        # JSON Web Tokens.
        rf"{_L}eyJ[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{4,}}",
    )
)

# Authorization schemes: keep the scheme so the reader still sees what was sent.
_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(bearer\s+)[A-Za-z0-9._~+/=-]{16,}")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\\?[\"']?\s{0,4}[:=]\s{0,4}\\?[\"']?"
    r"(?:basic|bearer|token|digest|negotiate|apikey)\s{1,4})[^\s\"'\\,]{4,}"
)
# user:password@ in URLs and connection strings.
_URL_CREDENTIALS_RE = re.compile(r"(://[^\s/:@\"'\\]{0,256}:)[^\s/@\"'\\]{1,512}(?=@)")
_COOKIE_RE = re.compile(r"(?i)(?<![A-Za-z0-9])((?:set-)?cookie\s{0,4}:\s{0,4})[^\s=;]{1,128}=[^\r\n\"']+")

# label = value, label: value, "label": "value", --label value-with-equals.
_LABEL = (
    r"(?:password|passwd|pwd|passphrase|client[_-]?secret|secret(?:[_-]?(?:access[_-]?)?key)?"
    r"|(?:api|access|private|signing|encryption|account)[_-]?key|token|credentials?)"
)
_QUOTED_KV_RE = re.compile(
    rf"(?i)({_LABEL}(?:\\{{0,8}}[\"'])?\s{{0,8}}[:=]\s{{0,8}})"
    r"(?P<q>[\"'])(?!\[REDACTED\])(?:\\.|(?!(?P=q))[^\\\r\n]){1,4096}(?P=q)"
)
# The same, where the quotes are themselves escaped because JSON is nested in a
# string. The value ends at the first quote with the same escaping.
_ESCAPED_KV_RE = re.compile(
    rf"(?i)({_LABEL}(?:\\{{0,8}}[\"'])?\s{{0,8}}[:=]\s{{0,8}})"
    r"(?P<q>\\{1,8}[\"'])(?!\[REDACTED\])[^\r\n]{1,4096}?(?<!\\)(?P=q)"
)
_BARE_KV_RE = re.compile(
    rf"(?i)({_LABEL}(?:\\{{0,8}}[\"'])?\s{{0,8}}(?P<op>[:=])\s{{0,8}})(?!\[REDACTED\])"
    r"(?P<v>[^\s\"'\\,;&(){}\[\]<>]{4,4096})"
)

# Long high-entropy token (aggressive mode only).
_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{32,}")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _redact_bare(match: re.Match[str]) -> str:
    """Redact an unquoted value unless it reads as ordinary prose.

    ``token: scoped credentials are required`` is advice, ``token: a8f3k2x9`` is
    a secret. After a colon, a plain word followed by more text is left alone.
    """
    if match["op"] == ":" and re.fullmatch(r"[A-Za-z][a-z]*(?:-[a-z]+)*[.!?]?", match["v"]):
        rest = match.string[match.end() : match.end() + 1]
        if rest in (" ", ",", ";") or match["v"][-1] in ".!?":
            return match.group(0)
    return match.group(1) + PLACEHOLDER


def redact_text(text: str, *, aggressive: bool = False) -> str:
    """Return ``text`` with credentials replaced by :data:`PLACEHOLDER`.

    For serialised JSON use :func:`redact_json`, which also sees key names.
    """
    if not text:
        return text
    out = text
    for pattern in _PATTERNS:
        out = pattern.sub(PLACEHOLDER, out)
    out = _AUTH_HEADER_RE.sub(rf"\g<1>{PLACEHOLDER}", out)
    out = _BEARER_RE.sub(rf"\g<1>{PLACEHOLDER}", out)
    out = _URL_CREDENTIALS_RE.sub(rf"\g<1>{PLACEHOLDER}", out)
    out = _COOKIE_RE.sub(rf"\g<1>{PLACEHOLDER}", out)
    for quoted in (_QUOTED_KV_RE, _ESCAPED_KV_RE):
        out = quoted.sub(lambda m: f"{m.group(1)}{m['q']}{PLACEHOLDER}{m['q']}", out)
    out = _BARE_KV_RE.sub(_redact_bare, out)
    if aggressive:
        out = _ENTROPY_TOKEN.sub(
            lambda m: PLACEHOLDER if _shannon_entropy(m.group(0)) >= 4.0 else m.group(0),
            out,
        )
    return out


def _redact_mapping(value: dict[Any, Any], aggressive: bool) -> dict[Any, Any]:
    out: dict[Any, Any] = {}
    for key, item in value.items():
        new_key = key
        if isinstance(key, str) and not isinstance(key, Enum):
            new_key = redact_text(key, aggressive=aggressive)
            base, n = new_key, 2
            while new_key in out:  # two different secrets used as keys
                new_key = f"{base}#{n}"
                n += 1
            # Absent and boolean values are not secrets, and matter for diagnosis.
            if is_sensitive_key(key) and item not in (None, "") and not isinstance(item, bool):
                out[new_key] = PLACEHOLDER
                continue
        out[new_key] = redact_secrets(item, aggressive=aggressive)
    return out


def redact_secrets(value: Any, *, aggressive: bool = False) -> Any:
    """Recursively redact a JSON-like structure or Pydantic model.

    Returns a new object; the input is never modified. Strings are scrubbed with
    :func:`redact_text`, values under credential-like keys are blanked whatever
    they contain, and models come back as the same type. Other scalars and
    unknown objects are returned unchanged.
    """
    if isinstance(value, Enum):
        return value
    if isinstance(value, str):
        return redact_text(value, aggressive=aggressive)
    if isinstance(value, BaseModel):
        return redact_model(value, aggressive=aggressive)
    if isinstance(value, dict):
        return _redact_mapping(value, aggressive)
    if isinstance(value, list | tuple | set | frozenset):
        return [redact_secrets(v, aggressive=aggressive) for v in value]
    return value


def redact_model(model: _ModelT, *, aggressive: bool = False) -> _ModelT:
    """Return a copy of a Pydantic model with every string field redacted."""
    return model.model_copy(
        update={
            name: redact_secrets(getattr(model, name), aggressive=aggressive)
            for name in type(model).model_fields
        }
    )


def redact_json(document: str, *, aggressive: bool = False, indent: int | None = 2) -> str:
    """Redact a serialised JSON document. The result is always valid JSON."""
    data = redact_secrets(json.loads(document), aggressive=aggressive)
    return json.dumps(data, indent=indent, ensure_ascii=False)
