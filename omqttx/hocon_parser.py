from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# HOCON / NATS-CONF PARSER  (stdlib subset: objects, arrays, dotted)
# ═══════════════════════════════════════════════════════════════


class HoconParser:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)
        self.line = 1
        self.lines: Dict[str, int] = {}
        self.errors: List[Tuple[int, str]] = []
        self.includes: List[Tuple[str, int]] = []

    # ── low level ────────────────────────────────────────────
    def _peek(self, k: int = 0) -> str:
        j = self.i + k
        return self.s[j] if j < self.n else ""

    def _adv(self, k: int = 1) -> None:
        for _ in range(k):
            if self.i < self.n:
                if self.s[self.i] == "\n":
                    self.line += 1
                self.i += 1

    def _skip_comment(self) -> bool:
        c = self._peek()
        if c == "#" or (c == "/" and self._peek(1) == "/"):
            while self.i < self.n and self.s[self.i] != "\n":
                self.i += 1
            return True
        return False

    def ws(self, newlines: bool = True) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\ufeff" or (newlines and c == "\n"):
                self._adv()
            elif self._skip_comment():
                continue
            else:
                break

    def _skip_line(self) -> None:
        while self.i < self.n and self.s[self.i] != "\n":
            self.i += 1

    # ── grammar ──────────────────────────────────────────────
    def parse(self) -> Dict[str, Any]:
        obj = self.members([], None)
        return obj

    def members(self, path: List[str], end: Optional[str]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        while True:
            self.ws(True)
            while self._peek() in (",", ";") and self._peek():
                self._adv()
                self.ws(True)
            c = self._peek()
            if not c:
                if end:
                    self.errors.append((self.line, "unexpected end of file — missing '" + end + "'"))
                return obj
            if end and c == end:
                self._adv()
                return obj
            if c in "}]":
                self.errors.append((self.line, "unexpected '" + c + "'"))
                self._adv()
                continue
            start = self.i
            line = self.line
            key = self.key()
            if not key:
                self.errors.append((line, "cannot parse key near '" + self.s[start:start + 20].split("\n")[0] + "'"))
                self._skip_line()
                if self.i == start:
                    self._adv()
                continue
            if key == ["include"] and self._include_follows():
                continue
            self.ws(False)
            c = self._peek()
            append = False
            if c == "+" and self._peek(1) == "=":
                append = True
                self._adv(2)
                self.ws(False)
            elif c in "=:":
                self._adv()
                self.ws(False)
            full = path + key
            if self._peek() == "{":
                self._adv()
                val: Any = self.members(full, "}")
            else:
                val = self.value(full)
            self.lines[".".join(full)] = line
            self._set(obj, key, val, append)

    def _include_follows(self) -> bool:
        """`include "file"` (HOCON) or `include ./file.conf` (NATS): record and skip."""
        save = (self.i, self.line)
        self.ws(False)
        c = self._peek()
        if c and c not in "=:{" and not c.isspace():
            end = self.s.find("\n", self.i)
            end = self.n if end < 0 else end
            self.includes.append((self.s[self.i:end].strip().rstrip(";").strip('"'), self.line))
            self._skip_line()
            return True
        self.i, self.line = save
        return False

    def key(self) -> List[str]:
        c = self._peek()
        if c == '"':
            return [self.quoted()]
        j = self.i
        while j < self.n and self.s[j] not in " \t\r\n=:{}[],;#\"" and not self.s.startswith("+=", j) \
                and not self.s.startswith("//", j):
            j += 1
        raw = self.s[self.i:j]
        self.i = j
        if not raw:
            return []
        parts: List[str] = []
        for p in raw.split("."):
            if p:
                parts.append(p)
        return parts

    def quoted(self) -> str:
        self._adv()
        buf: List[str] = []
        while self.i < self.n:
            c = self.s[self.i]
            if c == "\\" and self.i + 1 < self.n:
                nx = self.s[self.i + 1]
                buf.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/"}.get(nx, nx))
                self.i += 2
                continue
            if c == '"':
                self.i += 1
                return "".join(buf)
            if c == "\n":
                self.errors.append((self.line, "unterminated string"))
                return "".join(buf)
            buf.append(c)
            self.i += 1
        self.errors.append((self.line, "unterminated string"))
        return "".join(buf)

    def value(self, path: List[str]) -> Any:
        c = self._peek()
        if c == "{":
            self._adv()
            return self.members(path, "}")
        if c == "[":
            self._adv()
            return self.array(path)
        if c == '"':
            v = self.quoted()
            rest = self._unquoted_tail()
            return v + rest if rest else v
        return self._scalar(self._unquoted_tail())

    def _unquoted_tail(self) -> str:
        j = self.i
        while j < self.n and self.s[j] not in "\n,}]#;" and not self.s.startswith("//", j):
            j += 1
        raw = self.s[self.i:j]
        self.i = j
        return raw.strip()

    def array(self, path: List[str]) -> List[Any]:
        out: List[Any] = []
        while True:
            self.ws(True)
            while self._peek() == ",":
                self._adv()
                self.ws(True)
            c = self._peek()
            if not c:
                self.errors.append((self.line, "unterminated array"))
                return out
            if c == "]":
                self._adv()
                return out
            before = self.i
            out.append(self.value(path + [str(len(out))]))
            if self.i == before:
                self.errors.append((self.line, "unexpected '" + c + "' in array"))
                self._adv()

    @staticmethod
    def _scalar(raw: str) -> Any:
        r = raw.strip()
        if r == "":
            return ""
        lo = r.lower()
        if lo in ("true", "on", "yes"):
            return True
        if lo in ("false", "off", "no"):
            return False
        if re.fullmatch(r"-?\d+", r):
            try:
                return int(r)
            except ValueError:
                return r
        if (r.startswith("'") and r.endswith("'")) and len(r) >= 2:
            return r[1:-1]
        return r

    @staticmethod
    def _set(obj: Dict[str, Any], key: List[str], val: Any, append: bool) -> None:
        cur = obj
        for k in key[:-1]:
            nx = cur.get(k)
            if not isinstance(nx, dict):
                nx = {} if nx is None else {"__value": nx}
                cur[k] = nx
            cur = nx
        last = key[-1]
        old = cur.get(last)
        if append:
            cur[last] = (old if isinstance(old, list) else ([] if old is None else [old])) + \
                        (val if isinstance(val, list) else [val])
        elif isinstance(old, dict) and isinstance(val, dict):
            HoconParser._merge(old, val)
        elif isinstance(old, dict) and not isinstance(val, dict):
            old["__value"] = val
        elif old is not None and not isinstance(old, dict) and isinstance(val, dict):
            val.setdefault("__value", old)
            cur[last] = val
        else:
            cur[last] = val

    @staticmethod
    def _merge(a: Dict[str, Any], b: Dict[str, Any]) -> None:
        for k, v in b.items():
            if isinstance(a.get(k), dict) and isinstance(v, dict):
                HoconParser._merge(a[k], v)
            else:
                a[k] = v

def parse_hocon(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[int, str]], List[Tuple[str, int]]]:
    p = HoconParser(text)
    d = p.parse()
    return d, p.lines, p.errors, p.includes

def hget(d: Any, path: str, default: Any = None) -> Any:
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur

def scalar(v: Any) -> Any:
    if isinstance(v, dict) and "__value" in v:
        return v["__value"]
    return v

def lno(lines: Dict[str, int], *paths: str) -> int:
    for p in paths:
        if p in lines:
            return lines[p]
        for k, v in lines.items():
            if k.startswith(p + "."):
                return v
    return 0

def _is_var(v: Any) -> bool:
    if isinstance(v, str) and v == "@BCRYPT_HASH@":
        return True  # placeholder left in the hardened NATS template
    return isinstance(v, str) and (v.startswith("${") or v.startswith("$") and re.fullmatch(r"\$[A-Za-z_]\w*", v) is not None)
