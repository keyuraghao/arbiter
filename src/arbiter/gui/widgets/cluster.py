"""The virtual vehicle's instrument cluster and ICSim-style controls, painted so the effect of a replay is visible at a glance."""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QCheckBox, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from .. import theme


def _round(color, width) -> QPen:
    pen = QPen(color, width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    return pen


class ClusterCanvas(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.speed = 0.0
        self.rpm = 0.0
        self.coolant = 20.0
        self.doors = 0b1111
        self.left = self.right = False
        self.setMinimumHeight(220)

    def set_state(self, st) -> None:
        shown = st.extra.get("spoof_speed", st.speed) if st.spoofed_speed_until > 0 else st.speed
        self.speed, self.rpm, self.coolant, self.doors = shown, st.rpm, st.coolant, st.doors_locked
        self.left, self.right = st.turn_left and st.blink, st.turn_right and st.blink
        self.update()

    def _gauge(
        self, p: QPainter, c: QPointF, r: float, value: float, vmax: float, label: str, unit: str, ticks: int
    ) -> None:
        t = theme.current()
        start, sweep = 225, -270
        p.setPen(_round(QColor(t.border), r * 0.09))
        p.drawArc(QRectF(c.x() - r, c.y() - r, 2 * r, 2 * r), start * 16, sweep * 16)
        frac = max(0.0, min(1.0, value / vmax))
        p.setPen(_round(QColor(t.accent), r * 0.09))
        p.drawArc(QRectF(c.x() - r, c.y() - r, 2 * r, 2 * r), start * 16, int(sweep * frac * 16))
        p.setPen(QPen(QColor(t.muted), 1.2))
        p.setFont(theme.mono_font(max(7, int(r * 0.09))))
        for k in range(ticks + 1):
            a = math.radians(start + sweep * k / ticks)
            o = QPointF(c.x() + math.cos(a) * r * 0.78, c.y() - math.sin(a) * r * 0.78)
            p.drawText(QRectF(o.x() - 20, o.y() - 8, 40, 16), Qt.AlignmentFlag.AlignCenter, f"{vmax * k / ticks:g}")
        a = math.radians(start + sweep * frac)
        p.setPen(_round(QColor(t.text), max(2.0, r * 0.03)))
        p.drawLine(c, QPointF(c.x() + math.cos(a) * r * 0.62, c.y() - math.sin(a) * r * 0.62))
        p.setPen(QColor(t.text))
        p.setFont(theme.mono_font(max(9, int(r * 0.2))))
        p.drawText(QRectF(c.x() - r, c.y() + r * 0.18, 2 * r, r * 0.3), Qt.AlignmentFlag.AlignCenter, f"{value:.0f}")
        p.setPen(QColor(t.muted))
        p.setFont(theme.mono_font(max(7, int(r * 0.1))))
        p.drawText(QRectF(c.x() - r, c.y() + r * 0.48, 2 * r, r * 0.2), Qt.AlignmentFlag.AlignCenter, f"{label} {unit}")

    def paintEvent(self, _e) -> None:
        t = theme.current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(t.surface))
        w, h = self.width(), self.height()
        r = min(w / 6.4, h / 2.4)
        self._gauge(p, QPointF(w * 0.2, h * 0.5), r, self.rpm / 1000, 8, "RPM", "x1000", 8)
        self._gauge(p, QPointF(w * 0.8, h * 0.5), r, self.speed, 240, "SPEED", "km/h", 6)
        # car seen from above with four doors
        cx, cy, cw, ch = w * 0.5, h * 0.52, r * 0.7, r * 1.45
        body = QRectF(cx - cw / 2, cy - ch / 2, cw, ch)
        p.setPen(QPen(QColor(t.border), 2))
        p.setBrush(QColor(t.raised))
        p.drawRoundedRect(body, cw * 0.35, cw * 0.35)
        for k, (side, row) in enumerate(((-1, 0), (1, 0), (-1, 1), (1, 1))):
            locked = bool(self.doors >> k & 1)
            y = cy - ch * 0.22 + row * ch * 0.32
            x = cx + side * cw / 2
            p.setPen(_round(QColor(t.ok if locked else t.err), 4))
            if locked:
                p.drawLine(QPointF(x, y - ch * 0.1), QPointF(x, y + ch * 0.1))
            else:
                p.drawLine(QPointF(x, y - ch * 0.1), QPointF(x + side * cw * 0.28, y + ch * 0.06))
        p.setPen(QColor(t.muted))
        p.setFont(theme.mono_font(8))
        p.drawText(
            QRectF(cx - r, cy + ch / 2 + 4, 2 * r, 16),
            Qt.AlignmentFlag.AlignCenter,
            "all locked" if self.doors == 15 else "all unlocked" if self.doors == 0 else f"locks {self.doors:04b}",
        )
        for on, side in ((self.left, -1), (self.right, 1)):
            ax = cx + side * cw * 1.1
            path = QPainterPath()
            path.moveTo(ax + side * 18, cy - ch * 0.48)
            path.lineTo(ax, cy - ch * 0.48 - 12)
            path.lineTo(ax, cy - ch * 0.48 + 12)
            path.closeSubpath()
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.ok) if on else QColor(t.border))
            p.drawPath(path)
        temp = max(0.0, min(1.0, (self.coolant - 20) / 100))
        bar = QRectF(cx - cw / 2, cy - ch / 2 - 22, cw, 6)
        p.setBrush(QColor(t.border))
        p.drawRoundedRect(bar, 3, 3)
        p.setBrush(QColor(t.err if self.coolant > 105 else t.obd))
        p.drawRoundedRect(QRectF(bar.left(), bar.top(), bar.width() * temp, 6), 3, 3)


class SimulatorPanel(QWidget):
    control = Signal(str, object)

    def __init__(self) -> None:
        super().__init__()
        self.canvas = ClusterCanvas()
        self.status = QLabel("Start a capture on the Virtual vehicle source to drive it.")
        self.status.setProperty("role", "muted")
        self.status.setWordWrap(True)
        accel = QPushButton("Hold to accelerate")
        accel.pressed.connect(lambda: self.control.emit("accelerate", True))
        accel.released.connect(lambda: self.control.emit("accelerate", False))
        auto = QPushButton("Scripted drive")
        auto.clicked.connect(lambda: self.control.emit("auto", True))
        left = QPushButton("Left signal")
        left.setCheckable(True)
        left.toggled.connect(lambda on: self.control.emit("turn_left", on))
        right = QPushButton("Right signal")
        right.setCheckable(True)
        right.toggled.connect(lambda on: self.control.emit("turn_right", on))
        self.door_boxes = []
        doors = QGridLayout()
        for k, name in enumerate(("Driver", "Passenger", "Rear left", "Rear right")):
            cb = QCheckBox(f"{name} locked")
            cb.setChecked(True)
            cb.toggled.connect(self._doors)
            self.door_boxes.append(cb)
            doors.addWidget(cb, k // 2, k % 2)
        row = QHBoxLayout()
        for b in (accel, auto, left, right):
            row.addWidget(b)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addWidget(self.canvas, 1)
        lay.addLayout(row)
        lay.addLayout(doors)
        lay.addWidget(self.status)
        self.setEnabled(False)

    def _doors(self) -> None:
        mask = sum(1 << k for k, cb in enumerate(self.door_boxes) if cb.isChecked())
        self.control.emit("doors", mask)

    def update_state(self, st) -> None:
        self.canvas.set_state(st)
        for k, cb in enumerate(self.door_boxes):
            locked = bool(st.doors_locked >> k & 1)
            if cb.isChecked() != locked:
                cb.blockSignals(True)
                cb.setChecked(locked)
                cb.blockSignals(False)
