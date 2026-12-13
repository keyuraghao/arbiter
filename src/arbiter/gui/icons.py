"""Vector icons drawn with QPainter at whatever size and device pixel ratio Qt asks for, so they stay sharp on any display."""

from __future__ import annotations

import math
from collections.abc import Callable

from PySide6.QtCore import QPointF, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QIcon, QIconEngine, QPainter, QPainterPath, QPen, QPixmap

from . import theme

Draw = Callable[[QPainter, float, QColor], None]


class _Engine(QIconEngine):
    def __init__(self, draw: Draw, color: str | None = None) -> None:
        super().__init__()
        self.draw = draw
        self.color = color

    def paint(self, p: QPainter, rect: QRect, mode: QIcon.Mode, state: QIcon.State) -> None:
        t = theme.current()
        c = QColor(self.color or t.text)
        if mode == QIcon.Mode.Disabled:
            c.setAlphaF(0.35)
        elif mode == QIcon.Mode.Active and not self.color:
            c = QColor(t.accent)
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = min(rect.width(), rect.height())
        p.translate(rect.x() + (rect.width() - s) / 2, rect.y() + (rect.height() - s) / 2)
        self.draw(p, s, c)
        p.restore()

    def pixmap(self, size: QSize, mode: QIcon.Mode, state: QIcon.State) -> QPixmap:
        pm = QPixmap(size)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        self.paint(p, QRect(0, 0, size.width(), size.height()), mode, state)
        p.end()
        return pm

    def clone(self) -> QIconEngine:
        return _Engine(self.draw, self.color)


def _pen(c: QColor, s: float, w: float = 0.085) -> QPen:
    pen = QPen(c, max(1.0, s * w))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    return pen


def _open(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    path = QPainterPath()
    path.moveTo(s * 0.14, s * 0.30)
    path.lineTo(s * 0.40, s * 0.30)
    path.lineTo(s * 0.48, s * 0.38)
    path.lineTo(s * 0.86, s * 0.38)
    path.lineTo(s * 0.80, s * 0.80)
    path.lineTo(s * 0.14, s * 0.80)
    path.closeSubpath()
    p.drawPath(path)


def _save(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    p.drawLine(QPointF(s * 0.5, s * 0.16), QPointF(s * 0.5, s * 0.62))
    p.drawLine(QPointF(s * 0.32, s * 0.46), QPointF(s * 0.5, s * 0.64))
    p.drawLine(QPointF(s * 0.68, s * 0.46), QPointF(s * 0.5, s * 0.64))
    p.drawLine(QPointF(s * 0.18, s * 0.82), QPointF(s * 0.82, s * 0.82))


def _start(p: QPainter, s: float, c: QColor) -> None:
    # a differential pair waking up: the CAN-H / CAN-L split
    p.setPen(_pen(c, s))
    for y0, dy in ((0.40, -0.16), (0.60, 0.16)):
        path = QPainterPath()
        path.moveTo(s * 0.12, s * (y0 + (0.10 if dy < 0 else -0.10)))
        path.lineTo(s * 0.32, s * (y0 + (0.10 if dy < 0 else -0.10)))
        path.lineTo(s * 0.40, s * (y0 + dy * 0.6))
        path.lineTo(s * 0.62, s * (y0 + dy * 0.6))
        path.lineTo(s * 0.70, s * (y0 + (0.10 if dy < 0 else -0.10)))
        path.lineTo(s * 0.88, s * (y0 + (0.10 if dy < 0 else -0.10)))
        p.drawPath(path)


def _stop(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(c)
    p.drawRoundedRect(QRectF(s * 0.26, s * 0.26, s * 0.48, s * 0.48), s * 0.08, s * 0.08)


def _restart(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    p.drawArc(QRectF(s * 0.2, s * 0.2, s * 0.6, s * 0.6), 60 * 16, 300 * 16)
    tip = QPointF(s * 0.5 + s * 0.3 * math.cos(math.radians(60)), s * 0.5 - s * 0.3 * math.sin(math.radians(60)))
    p.drawLine(tip, tip + QPointF(-s * 0.16, -s * 0.02))
    p.drawLine(tip, tip + QPointF(s * 0.0, s * 0.16))


def _replay(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    path = QPainterPath()
    path.moveTo(s * 0.30, s * 0.22)
    path.lineTo(s * 0.78, s * 0.50)
    path.lineTo(s * 0.30, s * 0.78)
    path.closeSubpath()
    p.drawPath(path)
    p.drawLine(QPointF(s * 0.16, s * 0.24), QPointF(s * 0.16, s * 0.76))


def _scroll(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    for k in range(3):
        y = s * (0.24 + 0.16 * k)
        p.drawLine(QPointF(s * 0.18, y), QPointF(s * 0.56, y))
    p.drawLine(QPointF(s * 0.74, s * 0.2), QPointF(s * 0.74, s * 0.78))
    p.drawLine(QPointF(s * 0.62, s * 0.66), QPointF(s * 0.74, s * 0.80))
    p.drawLine(QPointF(s * 0.86, s * 0.66), QPointF(s * 0.74, s * 0.80))


def _settings(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    for k, (y, x) in enumerate(((0.28, 0.62), (0.5, 0.36), (0.72, 0.56))):
        p.drawLine(QPointF(s * 0.14, s * y), QPointF(s * 0.86, s * y))
        p.setBrush(QColor(theme.current().bg))
        p.drawEllipse(QPointF(s * x, s * y), s * 0.08, s * 0.08)
        assert k >= 0


def _filter(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    path = QPainterPath()
    path.moveTo(s * 0.16, s * 0.22)
    path.lineTo(s * 0.84, s * 0.22)
    path.lineTo(s * 0.58, s * 0.52)
    path.lineTo(s * 0.58, s * 0.80)
    path.lineTo(s * 0.42, s * 0.72)
    path.lineTo(s * 0.42, s * 0.52)
    path.closeSubpath()
    p.drawPath(path)


def _map(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s, 0.07))
    for r in range(3):
        for k in range(4):
            rect = QRectF(s * (0.12 + 0.2 * k), s * (0.22 + 0.2 * r), s * 0.14, s * 0.14)
            if (r, k) in ((0, 2), (1, 1), (2, 3)):
                p.setBrush(QColor(theme.current().accent))
            else:
                p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(rect, s * 0.03, s * 0.03)


def _plot(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    path = QPainterPath()
    path.moveTo(s * 0.14, s * 0.70)
    for k in range(1, 8):
        x = 0.14 + k * 0.1
        path.lineTo(s * x, s * (0.5 - 0.22 * math.sin(k * 0.9)))
    p.drawPath(path)
    p.drawLine(QPointF(s * 0.12, s * 0.84), QPointF(s * 0.88, s * 0.84))


def _agent(p: QPainter, s: float, c: QColor) -> None:
    p.setPen(_pen(c, s))
    p.drawRoundedRect(QRectF(s * 0.2, s * 0.3, s * 0.6, s * 0.46), s * 0.12, s * 0.12)
    p.drawLine(QPointF(s * 0.5, s * 0.3), QPointF(s * 0.5, s * 0.16))
    p.setBrush(c)
    p.drawEllipse(QPointF(s * 0.38, s * 0.52), s * 0.04, s * 0.04)
    p.drawEllipse(QPointF(s * 0.62, s * 0.52), s * 0.04, s * 0.04)


def _logo(p: QPainter, s: float, c: QColor) -> None:
    """Arbiter mark: a rounded square holding the moment of arbitration, a recessive line that yields to a dominant one."""
    t = theme.current()
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#15181b"))
    p.drawRoundedRect(QRectF(s * 0.04, s * 0.04, s * 0.92, s * 0.92), s * 0.22, s * 0.22)
    amber = QColor(t.accent if t.name == "graphite" else "#f0a63a")
    pen = QPen(amber, s * 0.075)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    path = QPainterPath()
    path.moveTo(s * 0.2, s * 0.36)
    path.lineTo(s * 0.42, s * 0.36)
    path.lineTo(s * 0.5, s * 0.64)
    path.lineTo(s * 0.8, s * 0.64)
    p.drawPath(path)
    ghost = QPen(QColor("#5a6169"), s * 0.05)
    ghost.setCapStyle(Qt.PenCapStyle.RoundCap)
    ghost.setDashPattern([0.1, 1.6])
    p.setPen(ghost)
    p.drawLine(QPointF(s * 0.52, s * 0.36), QPointF(s * 0.8, s * 0.36))


DRAW = {
    "open": _open,
    "save": _save,
    "start": _start,
    "stop": _stop,
    "restart": _restart,
    "replay": _replay,
    "scroll": _scroll,
    "settings": _settings,
    "filter": _filter,
    "map": _map,
    "plot": _plot,
    "agent": _agent,
    "logo": _logo,
}


def icon(name: str, color: str | None = None) -> QIcon:
    return QIcon(_Engine(DRAW[name], color))


def app_icon() -> QIcon:
    ic = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256, 512):
        ic.addPixmap(_Engine(_logo).pixmap(QSize(size, size), QIcon.Mode.Normal, QIcon.State.Off))
    return ic
