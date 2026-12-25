import math
from pathlib import Path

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

# Shared visual contract for the native desktop UI. Keep page-level widgets on
# these values so Windows and Linux remain visually consistent.
TOKENS = {
    "color": {
        "canvas": "#0b1221",
        "surface": "#111c30",
        "surface_raised": "#15243b",
        "surface_hover": "#1b2d49",
        "border": "#263954",
        "border_strong": "#355071",
        "text": "#edf3ff",
        "text_muted": "#a9bad4",
        "text_subtle": "#8296b5",
        "blue": "#799bff",
        "turquoise": "#47e4bf",
        "turquoise_ink": "#08221d",
        "amber": "#ffbd72",
        "danger": "#ff7e88",
        "selection": "#24436c",
    },
    "type": {"family": "Segoe UI", "body": 14, "small": 12, "heading": 26},
    "space": {"xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24},
    "radius": {"control": 9, "card": 16, "hero": 20},
    "motion": {"duration_ms": 140},
}
BLUE = TOKENS["color"]["blue"]
MINT = TOKENS["color"]["turquoise"]
AMBER = TOKENS["color"]["amber"]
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


def brand_icon(size: int = 48) -> QIcon:
    """Load a rasterized size generated from the canonical brand SVG."""
    path = Path(__file__).resolve().parent / "assets" / "branding" / "icons" / f"cybershield-{size}.png"
    if not path.is_file():
        path = path.with_name("cybershield-48.png")
    return QIcon(str(path))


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


CSS = f"""
QWidget {{ background:{TOKENS['color']['canvas']}; color:{TOKENS['color']['text']};
    font:{TOKENS['type']['body']}px "Segoe UI", "Noto Sans", sans-serif; }}
QLabel {{ background:transparent; }}
QFrame#rail {{ background:{TOKENS['color']['surface']};
    border-right:1px solid {TOKENS['color']['border']}; }}
QFrame#card {{ background:{TOKENS['color']['surface']};
    border:1px solid {TOKENS['color']['border']}; border-radius:{TOKENS['radius']['card']}px; }}
QPushButton {{ color:{TOKENS['color']['text']}; font-weight:600;
    background:{TOKENS['color']['surface_raised']}; border:1px solid {TOKENS['color']['border_strong']};
    padding:10px 15px; border-radius:{TOKENS['radius']['control']}px; }}
QPushButton:hover {{ background:{TOKENS['color']['surface_hover']}; border-color:{TOKENS['color']['blue']}; }}
QPushButton:pressed {{ background:{TOKENS['color']['selection']}; }}
QPushButton#primary {{ color:{TOKENS['color']['turquoise_ink']}; background:{TOKENS['color']['turquoise']};
    border:1px solid {TOKENS['color']['turquoise']}; }}
QPushButton#primary:hover {{ background:#68edcc; border-color:#8bf4da; }}
QPushButton#primary:pressed {{ background:#32cda8; }}
QPushButton#nav {{ background:transparent; color:{TOKENS['color']['text_muted']};
    text-align:left; border:1px solid transparent; padding:12px 14px; }}
QPushButton#nav:checked {{ background:#193653; color:{TOKENS['color']['text']};
    border-left:3px solid {TOKENS['color']['turquoise']}; }}
QPushButton#nav:hover {{ background:{TOKENS['color']['surface_hover']}; }}
QPushButton:disabled {{ color:{TOKENS['color']['text_subtle']}; background:#111a29; border-color:#1c2a3d; }}
QPushButton:focus, QLineEdit:focus, QComboBox:focus {{ border:1px solid {TOKENS['color']['turquoise']}; }}
QLineEdit,QComboBox,QSpinBox,QDateEdit {{ color:{TOKENS['color']['text']};
    background:#0e1829; border:1px solid {TOKENS['color']['border_strong']};
    border-radius:{TOKENS['radius']['control']}px; padding:9px; selection-background-color:{TOKENS['color']['selection']}; }}
QLineEdit:hover,QComboBox:hover {{ border-color:{TOKENS['color']['blue']}; }}
QTableWidget,QTreeWidget,QListWidget {{ alternate-background-color:#142139;
    background:{TOKENS['color']['surface']}; border:1px solid {TOKENS['color']['border']};
    border-radius:10px; outline:none; gridline-color:#1e2d44;
    selection-background-color:{TOKENS['color']['selection']}; selection-color:{TOKENS['color']['text']}; }}
QTableWidget::item,QTreeWidget::item {{ padding:6px; border-bottom:1px solid #1c2a40; }}
QHeaderView::section {{ background:{TOKENS['color']['surface_raised']}; color:{TOKENS['color']['text_muted']};
    border:0; border-bottom:1px solid {TOKENS['color']['border']}; padding:10px 9px; text-align:left; }}
QProgressBar {{ color:{TOKENS['color']['text']}; border:1px solid {TOKENS['color']['border']};
    background:{TOKENS['color']['surface_raised']}; min-height:8px; border-radius:4px; text-align:center; }}
QProgressBar::chunk {{ background:{TOKENS['color']['turquoise']}; border-radius:3px; }}
QCheckBox,QRadioButton {{ spacing:8px; }}
QCheckBox::indicator,QRadioButton::indicator {{ width:17px; height:17px; }}
QMenu {{ background:{TOKENS['color']['surface']}; border:1px solid {TOKENS['color']['border']}; padding:5px; }}
QMenu::item {{ padding:8px 24px; border-radius:5px; }}
QMenu::item:selected {{ background:{TOKENS['color']['surface_hover']}; }}
QMessageBox,QDialog {{ background:{TOKENS['color']['canvas']}; }}
QScrollBar:vertical {{ background:#101a2b; width:10px; margin:2px; }}
QScrollBar::handle:vertical {{ background:#365174; border-radius:5px; min-height:25px; }}
QScrollBar::handle:vertical:hover {{ background:{TOKENS['color']['blue']}; }}
QScrollBar:horizontal {{ background:#101a2b; height:10px; margin:2px; }}
QScrollBar::handle:horizontal {{ background:#365174; border-radius:5px; min-width:25px; }}
QScrollBar::add-line,QScrollBar::sub-line {{ width:0; height:0; }}
QToolTip {{ color:{TOKENS['color']['text']}; background:{TOKENS['color']['surface_raised']};
    border:1px solid {TOKENS['color']['border_strong']}; padding:5px; }}
"""
