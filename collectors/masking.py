"""Masking of secrets in text that leaves the server (error log samples).

mirror applies the same rules once more before anything is sent to an AI model
(mirror/server/ai/redact.ts); both are tested against farsight/tests/redact_cases.json.

Order matters: mnemonics first (a "mnemonic: w1 w2 ..." key=value rule would otherwise
hide only the first word), then fixed-format secrets, then key=value pairs.
"""

from __future__ import annotations

import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_words() -> frozenset:
    try:
        with open(os.path.join(_HERE, "bip39_english.txt"), encoding="ascii") as f:
            return frozenset(w.strip() for w in f if w.strip())
    except OSError:
        return frozenset()


BIP39 = _load_words()
MNEMONIC_MIN = 12
_WORD_RUN = re.compile(r"\b[a-z]{3,8}(?:[ \t]+[a-z]{3,8}){%d,}\b" % (MNEMONIC_MIN - 1))
_WORD = re.compile(r"[a-z]+")


def _mask_mnemonics(text: str) -> str:
    if not BIP39:
        return text

    def repl(m):
        s = m.group(0)
        words = list(_WORD.finditer(s))
        out, last, i = [], 0, 0
        while i < len(words):
            j = i
            while j < len(words) and words[j].group(0) in BIP39:
                j += 1
            if j - i >= MNEMONIC_MIN:
                out.append(s[last:words[i].start()])
                out.append("<mnemonic>")
                last = words[j - 1].end()
            i = max(j, i + 1)
        out.append(s[last:])
        return "".join(out)

    return _WORD_RUN.sub(repl, text)


_CARD = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w.-])")
_CARD_PREFIX = re.compile(r"^(?:4\d{12}(?:\d{3}){0,2}|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{13}|2720\d{12}|"
                          r"3[47]\d{13}|6(?:011|5\d\d)\d{12,15}|35\d{14,17}|62\d{14,17})$")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mask_cards(text: str) -> str:
    def repl(m):
        digits = re.sub(r"[ -]", "", m.group(0))
        return "<card>" if _CARD_PREFIX.match(digits) and _luhn(digits) else m.group(0)

    return _CARD.sub(repl, text)


_KEYWORDS = (r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|privkey|"
             r"authorization|cookie|session|mnemonic|seed|suri|credential")
_VALUE = r"(\\?\"(?:[^\"\\]|\\.)*?\\?\"|'[^']*'|[^\s,;&}\]]+)"
_B58 = "1-9A-HJ-NP-Za-km-z"

RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "<private key>"),
    # signed URLs and webhooks: ?key=...&token=...
    (re.compile(r"(?i)([?&](?:key|token|sig|signature|access_token|x-amz-signature|x-amz-credential|"
                r"x-amz-security-token)=)[^&\s\"'#]+"), r"\1***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}"), "<jwt>"),
    # tokens of well-known services, recognisable by their prefix
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|glpat-[\w-]{20,}|"
                r"xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|"
                r"sk-ant-[\w-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,})"),
     "<token>"),
    (re.compile(r"\b\d{8,10}:AA[\w-]{33}\b"), "<token>"),  # Telegram bot
    # "Secret seed: 0x...", "private key = ..." (two words)
    (re.compile(r"(?i)\b((?:secret|private|recovery)[ \t]+(?:key|seed|phrase)\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1***"),
    # db_password=..., "client_secret": "...", x-api-key: ...
    (re.compile(r"(?i)(\b[\w.-]*?(?:" + _KEYWORDS + r")[\w.-]*?s?\\?[\"']?\s*[=:]\s*)" + _VALUE), r"\1***"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s/]+@"), r"\1***@"),  # user:password@host
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "<aws key>"),
    # 64 hex digits right after a private / secret / seed word (bare 64 hex is a tx or block hash)
    (re.compile(r"(?i)(\b(?:priv(?:ate)?[ _-]*key|privkey|secret(?:[ _-]*(?:key|seed))?|seed|sk)\b[^0-9A-Za-z\n]{0,20})"
                r"(?:0x)?[0-9a-f]{64}\b"), r"\1<private key>"),
    # bitcoin WIF private keys (51 / 52 chars; SS58 addresses are 47-48) and extended private keys
    (re.compile(r"\b(?:5[HJK][" + _B58 + r"]{49}|[KL][" + _B58 + r"]{51}|[xyzt]prv[" + _B58 + r"]{100,108})\b"),
     "<private key>"),
]


def mask(text: str) -> str:
    text = _mask_mnemonics(text)
    for rx, repl in RULES:
        text = rx.sub(repl, text)
    return _mask_cards(text)
