import math

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import (
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

BLUE = "#799bff"
MINT = "#47e4bf"
AMBER = "#ffbd72"
ICONS = {
    "home": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "scan": "M3 9V4h5 M16 4h5v5 M3 15v5h5 M16 20h5v-5 M2 12h20",
    "shield": "M12 2L3 6v5q0 7 9 11 9-4 9-11V6Z M8 12l3 3 5-6",
    "time": "M3 11a9 9 0 1 1 2 7 M3 5v6h6 M12 7v6l4 2",
    "lock": "M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3",
    "gear": "M10 3h4l1 3 3-1 2 3-2 3 3 2-1 4-4 0-2 4h-4l-2-4H4l-1-4 3-2-2-3 2-3 3 1Z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
    "pulse": "M2 12h5l3-9 4 18 3-9h5",
    "alert": "M12 3 2 21h20Z M12 9v5 M12 17v.2",
    "folder": "M2 6h8l2 2h10v12H2Z",
    "file": "M5 3h9l5 5v13H5Z M14 3v6h5 M8 13h8 M8 17h6",
    "drive": "M3 14l3-10h12l3 10v6H3Z M3 14h18 M16 17h1",
    "arrow": "M4 12h16 M14 6l6 6-6 6",
    "list": "M5 6h15 M5 12h15 M5 18h15",
    "down": "M12 3v13 M7 11l5 5 5-5 M4 17v4h16v-4",
}


def icon(name, color=BLUE, size=20):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{ICONS[name]}" stroke="{color}" stroke-width="1.7" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    QSvgRenderer(svg.encode()).render(p)
    p.end()
    pix.setDevicePixelRatio(2)
    return QIcon(pix)


def label(text, size=14, color="#eaf0ff", weight=500):
    v = QLabel(text)
    v.setTextFormat(Qt.PlainText)
    v.setStyleSheet(
        f"font-size:{size}px;color:{color};font-weight:{weight};background:transparent"
    )
    return v


def glyph(name, color=BLUE, size=22):
    v = QLabel()
    v.setPixmap(icon(name, color, size).pixmap(size, size))
    return v


def button(text, fn, name=None, mode=""):
    b = QPushButton(text)
    b.setObjectName(mode)
    b.setCursor(Qt.PointingHandCursor)
    if name:
        b.setIcon(icon(name, "#ffffff" if mode == "primary" else "#abc0ef"))
        b.setIconSize(QSize(19, 19))
    b.clicked.connect(lambda: fn())
    return b


def box(parent=None, h=False, pad=0, gap=12):
    l = (QHBoxLayout if h else QVBoxLayout)(parent)
    l.setContentsMargins(pad, pad, pad, pad)
    l.setSpacing(gap)
    return l


def card(h=False, pad=19):
    frame = QFrame()
    frame.setObjectName("card")
    return frame, box(frame, h, pad)


class Hero(QFrame):
    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        bg = QLinearGradient(0, 0, r.width(), r.height())
        bg.setColorAt(0, QColor("#192b54"))
        bg.setColorAt(1, QColor("#10233c"))
        p.setBrush(bg)
        p.setPen(QColor("#2b4972"))
        p.drawRoundedRect(r, 20, 20)
        p.translate(self.width() - self.width() * 0.21, self.height() / 2)
        scale = min(self.height() / 228, self.width() / 840)
        p.scale(scale, scale)
        glow = QRadialGradient(0, 0, 165)
        glow.setColorAt(0, QColor(54, 192, 255, 140))
        glow.setColorAt(1, QColor(36, 111, 240, 0))
        p.setPen(Qt.NoPen)
        p.setBrush(glow)
        p.drawEllipse(QPointF(), 166, 166)
        p.setBrush(Qt.NoBrush)
        for i in range(3):
            p.setPen(QPen(QColor(119, 205, 255, 95 - 25 * i), 1))
            p.drawEllipse(QPointF(), 85 + 22 * i, 85 + 22 * i)
        for i in range(52):
            a = i * 2.4
            d = 94 + (i * 31) % 75
            x, y = d * math.cos(a), d * math.sin(a)
            if abs(y) < 103:
                p.setPen(QPen(QColor(111, 222, 255, 180), 4 if i % 7 == 0 else 1.4))
                p.drawPoint(QPointF(x, y))
        path = QPainterPath(QPointF(0, -69))
        path.cubicTo(20, -55, 40, -51, 56, -47)
        path.cubicTo(58, 12, 52, 43, 0, 71)
        path.cubicTo(-52, 43, -58, 12, -56, -47)
        path.cubicTo(-40, -51, -20, -55, 0, -69)
        for i in range(2):
            grad = QLinearGradient(-38, -60, 32, 63)
            grad.setColorAt(0, QColor("#bafff8" if not i else "#42e3d3"))
            grad.setColorAt(1, QColor("#4488ff" if not i else "#1752c8"))
            p.setBrush(grad)
            p.setPen(QPen(QColor("#b4efff"), 1.4))
            p.drawPath(path)
            p.scale(0.88, 0.88)
        p.setPen(QPen(QColor("white"), 10, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPolyline([QPointF(-25, 0), QPointF(-6, 19), QPointF(27, -19)])
        p.end()


CSS = """
QWidget{background:#0b1221;color:#e5edfc;font:14px "Segoe UI"}
QLabel{background:transparent}
QFrame#rail{background:#101a2d;border-right:1px solid #22314a}
QFrame#card{background:#121e33;border:1px solid #233451;border-radius:16px}
QPushButton{font-weight:600;background:#203250;border:1px solid #324769;padding:10px 15px;border-radius:9px}
QPushButton:hover{background:#2d476f}
QPushButton#primary{background:#456dff;border:1px solid #6588ff}
QPushButton#primary:hover{background:#5883ff}
QPushButton#nav{background:transparent;color:#a6b6d2;text-align:left;border:none;padding:13px 14px}
QPushButton#nav:checked{background:#203762;color:#fff}
QPushButton#nav:hover{background:#1b2c4b}
QPushButton:disabled{color:#7d8ba6}
QPushButton:focus{border:1px solid #71dbef}
QTableWidget{background:#121e33;border:0;outline:none;selection-background-color:#253f6b;selection-color:white}
QHeaderView::section{background:#182741;color:#a2b3cf;border:none;padding:9px;text-align:left}
QLineEdit,QComboBox{background:#101a2d;border:1px solid #30415e;border-radius:8px;padding:9px}
QProgressBar{border:0;background:#213553;height:5px;border-radius:2px}
QProgressBar::chunk{background:#47e4bf}
QScrollBar:vertical{background:#142139;width:10px}
QScrollBar::handle:vertical{background:#375178;border-radius:5px;min-height:25px}
QToolTip{color:white;background:#203250;border:1px solid #435880}
"""
