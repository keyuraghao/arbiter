"""A light time-series plot painted with QPainter: multiple traces, auto-scale, grid, legend and a hover readout."""

from __future__ import annotations

import bisect
import math
from dataclasses import dataclass, field

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget

from .. import theme

PALETTE = ["#f0a63a", "#5fc6c4", "#c28fe0", "#86b97a", "#6fa3e8", "#e07fae", "#d9a45a", "#e2675f"]


@dataclass
class Trace:
    name: str
    color: str
    xs: list[float] = field(default_factory=list)
    ys: list[float] = field(default_factory=list)
    max_points: int = 20000

    def add(self, x: float, y: float) -> None:
        self.xs.append(x)
        self.ys.append(y)
        if len(self.xs) > self.max_points:
            cut = len(self.xs) - self.max_points
            del self.xs[:cut], self.ys[:cut]


def _nice_step(span: float, target: int) -> float:
    if span <= 0 or not math.isfinite(span):
        return 1.0
    raw = span / target
    mag = 10 ** math.floor(math.log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


class PlotWidget(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.traces: list[Trace] = []
        self.hover: QPointF | None = None
        self.window: float | None = None  # seconds of history shown; None shows everything
        self.setMouseTracking(True)
        self.setMinimumHeight(140)

    def add_trace(self, name: str) -> Trace:
        for t in self.traces:
            if t.name == name:
                return t
        t = Trace(name, PALETTE[len(self.traces) % len(PALETTE)])
        self.traces.append(t)
        self.update()
        return t

    def remove(self, name: str) -> None:
        self.traces = [t for t in self.traces if t.name != name]
        self.update()

    def clear(self) -> None:
        self.traces = []
        self.update()

    def _bounds(self):
        xs = [x for t in self.traces for x in t.xs]
        if not xs:
            return 0.0, 1.0, 0.0, 1.0
        x1 = max(xs)
        x0 = max(min(xs), x1 - self.window) if self.window else min(xs)
        ys = [y for t in self.traces for x, y in zip(t.xs, t.ys, strict=True) if x >= x0]
        y0, y1 = (min(ys), max(ys)) if ys else (0.0, 1.0)
        if y1 - y0 < 1e-9:
            y0, y1 = y0 - 1, y1 + 1
        pad = (y1 - y0) * 0.08
        return x0, x1 if x1 > x0 else x0 + 1, y0 - pad, y1 + pad

    def paintEvent(self, _e) -> None:
        t = theme.current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(t.surface))
        area = QRectF(54, 12, max(10, self.width() - 66), max(10, self.height() - 40))
        x0, x1, y0, y1 = self._bounds()

        def sx(x: float) -> float:
            return area.left() + (x - x0) / (x1 - x0) * area.width()

        def sy(y: float) -> float:
            return area.bottom() - (y - y0) / (y1 - y0) * area.height()

        p.setFont(theme.mono_font(8))
        grid = QPen(QColor(t.grid), 1)
        ystep = _nice_step(y1 - y0, 5)
        y = math.ceil(y0 / ystep) * ystep
        while y <= y1:
            p.setPen(grid)
            p.drawLine(QPointF(area.left(), sy(y)), QPointF(area.right(), sy(y)))
            p.setPen(QColor(t.muted))
            p.drawText(
                QRectF(0, sy(y) - 8, 48, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{y:g}"
            )
            y += ystep
        xstep = _nice_step(x1 - x0, 6)
        x = math.ceil(x0 / xstep) * xstep
        while x <= x1:
            p.setPen(grid)
            p.drawLine(QPointF(sx(x), area.top()), QPointF(sx(x), area.bottom()))
            p.setPen(QColor(t.muted))
            p.drawText(QRectF(sx(x) - 30, area.bottom() + 4, 60, 14), Qt.AlignmentFlag.AlignCenter, f"{x:g}s")
            x += xstep
        if not self.traces:
            p.setPen(QColor(t.muted))
            p.setFont(self.font())
            p.drawText(
                area,
                Qt.AlignmentFlag.AlignCenter,
                "Right-click a field in the protocol tree or an id in the bus map and choose Plot",
            )
            return
        p.setClipRect(area.adjusted(-2, -2, 2, 2))
        for tr in self.traces:
            if not tr.xs:
                continue
            k0 = bisect.bisect_left(tr.xs, x0)
            pts = list(zip(tr.xs[k0:], tr.ys[k0:], strict=True))
            # decimate to about two points per pixel column for a smooth, fast line
            stride = max(1, len(pts) // int(area.width() * 2))
            path = QPainterPath()
            for n, (xv, yv) in enumerate(pts[::stride]):
                pt = QPointF(sx(xv), sy(yv))
                if n == 0:
                    path.moveTo(pt)
                else:
                    path.lineTo(pt)
            pen = QPen(QColor(tr.color), 1.6)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            p.drawPath(path)
        p.setClipping(False)
        lx = area.left() + 8
        for tr in self.traces:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(tr.color))
            p.drawRoundedRect(QRectF(lx, area.top() + 6, 10, 10), 2, 2)
            p.setPen(QColor(t.text))
            p.setFont(self.font())
            w = p.fontMetrics().horizontalAdvance(tr.name)
            p.drawText(QPointF(lx + 14, area.top() + 15), tr.name)
            lx += w + 30
        if self.hover is not None and area.contains(self.hover):
            hx = x0 + (self.hover.x() - area.left()) / area.width() * (x1 - x0)
            p.setPen(QPen(QColor(t.muted), 1, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(self.hover.x(), area.top()), QPointF(self.hover.x(), area.bottom()))
            lines = [f"t = {hx:.3f} s"]
            for tr in self.traces:
                k = bisect.bisect_right(tr.xs, hx) - 1
                if k >= 0:
                    lines.append(f"{tr.name}: {tr.ys[k]:g}")
            box = QRectF(min(self.hover.x() + 12, area.right() - 190), area.top() + 24, 180, 18 * len(lines) + 8)
            p.setPen(QPen(QColor(t.border)))
            p.setBrush(QColor(t.raised))
            p.drawRoundedRect(box, 6, 6)
            p.setPen(QColor(t.text))
            p.setFont(theme.mono_font(8))
            for n, line in enumerate(lines):
                p.drawText(QPointF(box.left() + 8, box.top() + 18 + 18 * n), line)

    def mouseMoveEvent(self, e) -> None:
        self.hover = e.position()
        self.update()

    def leaveEvent(self, _e) -> None:
        self.hover = None
        self.update()
