"""Display filters with Wireshark-style syntax.

Text is normalised into Python expression syntax, parsed with the standard `ast` module and compiled against a whitelist of node types into closures. Nothing is ever passed to eval.

Supported: field names and protocol names, `== != < <= > >=` (and `eq ne lt le gt ge`), `&& || !` (and `and or not`), `contains`, `matches` / `~` (case-insensitive regex), `in {a b c..d}`, bit masks with `&`, byte index `can.data[0]` and slices `can.data[1:3]` (end exclusive), byte strings `de:ad:be:ef`, hex/decimal/float numbers and quoted strings.

Comparisons hold when any occurrence of a field satisfies them, except `!=` which holds when no occurrence equals. A bare protocol or field tests presence; a bare boolean field tests its value.
"""

from __future__ import annotations

import ast
import keyword
import re
import warnings
from collections.abc import Callable
from functools import lru_cache
from typing import Any

from .dissect.fields import FIELDS

Resolver = Callable[[str], list[Any]]
Predicate = Callable[[Resolver], bool]

# Fields the capture store can answer straight from the Frame, without running dissectors.
BASE_FIELDS = frozenset(
    {
        "can",
        "can.id",
        "can.extended",
        "can.rtr",
        "can.err",
        "can.fd",
        "can.brs",
        "can.esi",
        "can.dlc",
        "can.len",
        "can.data",
        "can.channel",
        "can.dir",
        "frame.time",
        "frame.label",
        "frame.number",
    }
)

_STRING_SPLIT = re.compile(r'("(?:[^"\\]|\\.)*")')
_BYTES = re.compile(r"(?<![\w.])([0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2})+)(?![\w.])")
_DOTTED = re.compile(r"(?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_WORDS = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


class FilterError(ValueError):
    pass


def _normalise(text: str) -> str:
    parts = _STRING_SPLIT.split(text)
    out = []
    for k, part in enumerate(parts):
        if k % 2:  # quoted string, keep verbatim
            out.append(part)
            continue
        p = _BYTES.sub(lambda m: f'__bytes("{m.group(1)}")', part)
        # dotted field names whose segments are Python keywords (dbc.in, acme.class) are escaped and restored in _field_name
        p = _DOTTED.sub(
            lambda m: ".".join(f"_kw_{seg}" if keyword.iskeyword(seg) else seg for seg in m.group(0).split(".")), p
        )
        p = p.replace("&&", " and ").replace("||", " or ")
        p = re.sub(r"!(?!=)", " not ", p)
        p = re.sub(r"\bcontains\b", " @ ", p)
        p = re.sub(r"\bmatches\b|~", " // ", p)
        p = re.sub(r"\b(eq|ne|lt|le|gt|ge)\b", lambda m: f" {_WORDS[m.group(1)]} ", p)
        p = re.sub(r"(0[xX][0-9A-Fa-f]+|\d+)\s*\.\.\s*(0[xX][0-9A-Fa-f]+|\d+)", r"__range(\1,\2)", p)
        out.append(p)
    joined = "".join(out)
    # Inside set braces, whitespace separates members: {1 2 0x3} -> {1, 2, 0x3}
    return re.sub(
        r"\{([^{}]*)\}", lambda m: "{" + re.sub(r"(?<=[\w)\"])\s+(?=[\w_\"(])", ", ", m.group(1).strip()) + "}", joined
    )


def _field_name(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(p[4:] if p.startswith("_kw_") else p for p in reversed(parts))
    return None


def _as_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, (bytes, bytearray)) and 1 <= len(v) <= 8:
        return int.from_bytes(v, "big")
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return None


def _equal(a: Any, b: Any) -> bool:
    if isinstance(b, tuple):  # inclusive range from a set literal
        lo, hi = b
        return isinstance(a, (int, float)) and not isinstance(a, bool) and lo <= a <= hi
    if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
        return bytes(a) == bytes(b)
    if isinstance(a, str) or isinstance(b, str):
        return str(a) == str(b)
    if isinstance(a, (bytes, bytearray)) or isinstance(b, (bytes, bytearray)):
        ia, ib = _as_int(a), _as_int(b)
        return ia is not None and ia == ib
    try:
        return a == b
    except TypeError:
        return False


def _order(a: Any, b: Any, op: str) -> bool:
    if isinstance(a, (bytes, bytearray)) or isinstance(b, (bytes, bytearray)):
        a, b = _as_int(a), _as_int(b)
    if a is None or b is None or isinstance(a, str) != isinstance(b, str):
        return False
    try:
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    except TypeError:
        return False


def _contains(a: Any, b: Any) -> bool:
    if isinstance(a, (bytes, bytearray)):
        if isinstance(b, int) and 0 <= b <= 255:
            return b in a
        if isinstance(b, str):
            return b.encode("latin-1", "replace") in a
        return isinstance(b, (bytes, bytearray)) and bytes(b) in a
    return str(b).lower() in str(a).lower()


class _Compiler:
    def __init__(self) -> None:
        self.fields: set[str] = set()

    def predicate(self, node: ast.AST) -> Predicate:
        if isinstance(node, ast.BoolOp):
            parts = [self.predicate(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return lambda r: all(p(r) for p in parts)
            return lambda r: any(p(r) for p in parts)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = self.predicate(node.operand)
            return lambda r: not inner(r)
        if isinstance(node, ast.Compare):
            return self.compare(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.MatMult, ast.FloorDiv)):
            left, right = self.values(node.left), self.literal(node.right)
            if isinstance(node.op, ast.MatMult):
                return lambda r: any(_contains(v, right) for v in left(r))
            try:
                rx = re.compile(str(right), re.I)
            except re.error as exc:
                raise FilterError(f"bad regular expression: {exc}") from exc
            return lambda r: any(
                rx.search(v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)) for v in left(r)
            )
        name = _field_name(node)
        if name is not None or isinstance(node, (ast.Subscript, ast.BinOp)):
            values = self.values(node)
            kind = FIELDS[name].kind if name in FIELDS else ""
            if kind == "bool":
                return lambda r: any(bool(v) for v in values(r))
            return lambda r: bool(values(r))
        raise FilterError("expected a test such as can.id == 0x123")

    def compare(self, node: ast.Compare) -> Predicate:
        if len(node.ops) != 1:
            raise FilterError("chained comparisons are not supported; join tests with &&")
        op = node.ops[0]
        left = self.values(node.left)
        if isinstance(op, (ast.In, ast.NotIn)):
            if not isinstance(node.comparators[0], (ast.Set, ast.Tuple, ast.List)):
                raise FilterError("'in' expects a set such as {0x100 0x200..0x2ff}")
            members = [self.literal(e) for e in node.comparators[0].elts]
            pred: Predicate = lambda r: any(_equal(v, m) for v in left(r) for m in members)  # noqa: E731
            return (lambda r: not pred(r)) if isinstance(op, ast.NotIn) else pred
        right_node = node.comparators[0]
        if _field_name(right_node) is not None or isinstance(right_node, ast.Subscript):
            rvals = self.values(right_node)
            sym = _OPS.get(type(op))
            if sym is None:
                raise FilterError("unsupported comparison")
            symbol: str = sym
            if symbol == "==":
                return lambda r: any(_equal(a, b) for a in left(r) for b in rvals(r))
            if symbol == "!=":
                return lambda r: not any(_equal(a, b) for a in left(r) for b in rvals(r))
            return lambda r: any(_order(a, b, symbol) for a in left(r) for b in rvals(r))
        right = self.literal(right_node)
        symbol = _OPS.get(type(op), "")
        if symbol == "==":
            return lambda r: any(_equal(v, right) for v in left(r))
        if symbol == "!=":
            return lambda r: (vals := left(r)) != [] and not any(_equal(v, right) for v in vals)
        if symbol in ("<", "<=", ">", ">="):
            return lambda r: any(_order(v, right, symbol) for v in left(r))
        raise FilterError("unsupported comparison")

    def values(self, node: ast.AST) -> Callable[[Resolver], list[Any]]:
        name = _field_name(node)
        if name is not None:
            if name not in FIELDS:
                close = sorted(f for f in FIELDS if f.startswith(name.split(".")[0]))[:5]
                raise FilterError(f"unknown field {name!r}" + (f"; did you mean {', '.join(close)}?" if close else ""))
            self.fields.add(name)
            return lambda r: r(name)
        if isinstance(node, ast.Subscript):
            base = self.values(node.value)
            sl = node.slice
            if isinstance(sl, ast.Slice):
                lo = self.int_literal(sl.lower) if sl.lower else None
                hi = self.int_literal(sl.upper) if sl.upper else None
                return lambda r: [bytes(v[lo:hi]) for v in base(r) if isinstance(v, (bytes, bytearray)) and v[lo:hi]]
            idx = self.int_literal(sl)
            return lambda r: [v[idx] for v in base(r) if isinstance(v, (bytes, bytearray)) and -len(v) <= idx < len(v)]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.RShift)):
            base = self.values(node.left)
            mask = self.int_literal(node.right)
            if isinstance(node.op, ast.BitAnd):
                return lambda r: [i & mask for v in base(r) if (i := _as_int(v)) is not None]
            if isinstance(node.op, ast.RShift):
                return lambda r: [i >> mask for v in base(r) if (i := _as_int(v)) is not None]
            return lambda r: [i | mask for v in base(r) if (i := _as_int(v)) is not None]
        raise FilterError("left side of a test must be a field, a byte slice or a masked field")

    def int_literal(self, node: ast.AST | None) -> int:
        value = self.literal(node) if node is not None else None
        if not isinstance(value, int) or isinstance(value, bool):
            raise FilterError("expected an integer")
        return value

    def literal(self, node: ast.AST) -> Any:
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (int, float, str))
            and not isinstance(node.value, bool)
        ):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            v = self.literal(node.operand)
            if isinstance(v, (int, float)):
                return -v
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
            args = [self.literal(a) for a in node.args]
            if node.func.id == "__bytes" and len(args) == 1:
                return bytes.fromhex(re.sub(r"[:\-]", "", args[0]))
            if node.func.id == "__range" and len(args) == 2 and all(isinstance(a, int) for a in args):
                return (min(args), max(args))
        raise FilterError("expected a number, a quoted string, a byte string like de:ad or a range like 0x100..0x1ff")


_OPS = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}


# Which list protocols can carry fields under each prefix. Anything not listed (dbc., custom protocols) dissects every frame.
_PREFIX_PROTOCOLS = {
    "isotp": {"ISO-TP", "UDS", "OBD-II"},
    "uds": {"UDS"},
    "obd": {"OBD-II"},
    "j1939": {"J1939"},
    "canopen": {"CANopen"},
    "frame": None,
    "can": None,
}


def _protocols_for(fields: frozenset[str] | set[str]) -> set[str] | None:
    out: set[str] = set()
    for f in fields:
        prefix = f.split(".", 1)[0]
        if prefix == "can" and f.startswith("can.err"):
            out.add("CAN ERR")
            continue
        protos = _PREFIX_PROTOCOLS.get(prefix)
        if protos is None:
            return None
        out |= protos
    return out


class CompiledFilter:
    def __init__(self, text: str, predicate: Predicate | None, fields: set[str]) -> None:
        self.text = text
        self._predicate = predicate
        self.fields = frozenset(fields)
        self.needs_dissection = not self.fields <= BASE_FIELDS
        self.protocols = _protocols_for(self.fields - BASE_FIELDS)

    def dissect_for(self, protocol: str) -> bool:
        """Whether a frame whose list protocol is `protocol` can carry any field this filter reads."""
        if not self.needs_dissection:
            return False
        return self.protocols is None or protocol in self.protocols

    def __call__(self, resolve: Resolver) -> bool:
        if self._predicate is None:
            return True
        try:
            return bool(self._predicate(resolve))
        except (TypeError, ValueError, IndexError, re.error):
            return False


@lru_cache(maxsize=256)
def compile_filter(text: str) -> CompiledFilter:
    """Compile a display filter. An empty filter matches everything. Raises FilterError with a readable message."""
    text = (text or "").strip()
    if not text:
        return CompiledFilter("", None, set())
    if len(text) > 4000:
        raise FilterError("filter is too long")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # e.g. "0x7e8in" would print a SyntaxWarning on the user's terminal
            tree = ast.parse(_normalise(text).strip(), mode="eval")
    except SyntaxError as exc:
        hint = ""
        if re.search(r"(?<![=!<>])=(?!=)", text):
            hint = "; use == to compare"
        elif text.count("(") != text.count(")"):
            hint = "; unbalanced parentheses"
        elif text.count('"') % 2:
            hint = "; unterminated string"
        raise FilterError(f"syntax error near column {max(1, (exc.offset or 1))}{hint}") from None
    except (ValueError, RecursionError, MemoryError) as exc:
        raise FilterError("filter could not be parsed") from exc
    compiler = _Compiler()
    try:
        pred = compiler.predicate(tree.body)
    except RecursionError as exc:
        raise FilterError("filter is nested too deeply") from exc
    return CompiledFilter(text, pred, compiler.fields)


def validate(text: str) -> str | None:
    """Return None when the filter is valid, else the error message (used to colour the filter bar)."""
    try:
        compile_filter(text)
        return None
    except FilterError as exc:
        return str(exc)


def frame_resolver(frame, number: int = 0) -> Resolver:
    """Resolve base fields directly from a Frame, for filters that do not need dissection."""

    def resolve(name: str) -> list[Any]:
        if name == "can":
            return [True]
        if name == "can.id":
            return [frame.arbitration_id]
        if name == "can.extended":
            return [frame.extended]
        if name == "can.rtr":
            return [frame.remote]
        if name == "can.err":
            return [True] if frame.error else []
        if name == "can.fd":
            return [True] if frame.fd else []
        if name == "can.brs":
            return [frame.brs] if frame.fd else []
        if name == "can.esi":
            return [frame.esi] if frame.fd else []
        if name == "can.dlc":
            return [frame.dlc]
        if name == "can.len":
            return [len(frame.data)]
        if name == "can.data":
            return [frame.data] if frame.data else []
        if name == "can.channel":
            return [frame.channel] if frame.channel else []
        if name == "can.dir":
            return ["tx" if frame.tx else "rx"]
        if name == "frame.time":
            return [frame.timestamp]
        if name == "frame.label":
            return [frame.label] if frame.label else []
        if name == "frame.number":
            return [number]
        return []

    return resolve
