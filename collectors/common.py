"""Shared helpers for farsight collectors. Python 3.7+ stdlib only."""

from __future__ import annotations

import json
import os
import re
import tempfile

# Every request to the platform says who asks. Python's own name for it ("Python-urllib/3.x") is refused by
# proxies that stand in front of a platform (Cloudflare: 403, "error code: 1010"): nothing sent with it arrives.
USER_AGENT = "kernelis"

_DURATION = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw])\s*$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_duration(value) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    m = _DURATION.match(str(value))
    if not m:
        raise ValueError("invalid duration %r (use e.g. 30m, 24h, 7d)" % (value,))
    return float(m.group(1)) * _UNIT[m.group(2)]


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _num(v: float) -> str:
    v = float(v)
    return str(int(v)) if v.is_integer() and abs(v) < 1e15 else repr(v)


class Metrics:
    """Collects samples and renders Prometheus text format."""

    def __init__(self):
        self._fams = {}  # name -> (help, type, [(labels, value)])

    # first parameter is not called `name`, so `name` works as a label (python 3.7: no "/")
    def add(self, metric_: str, value, help_: str = "", type_: str = "gauge", **labels) -> None:
        if value is None:
            return
        fam = self._fams.setdefault(metric_, (help_ or metric_, type_, []))
        fam[2].append((labels, value))

    def render(self) -> str:
        out = []
        for name, (help_, type_, samples) in self._fams.items():
            out.append("# HELP %s %s" % (name, help_))
            out.append("# TYPE %s %s" % (name, type_))
            for labels, value in samples:
                if labels:
                    body = ",".join('%s="%s"' % (k, _esc(v)) for k, v in sorted(labels.items()))
                    out.append("%s{%s} %s" % (name, body, _num(value)))
                else:
                    out.append("%s %s" % (name, _num(value)))
        return "\n".join(out) + "\n"


def write_atomic(path: str, text: str) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def save_state(path: str, state: dict) -> None:
    write_atomic(path, json.dumps(state, indent=1, sort_keys=True))
