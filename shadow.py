#!/usr/bin/env python3
"""Shadow - gestor de datos y contraseñas cifrados. Interfaz con PySide6 (Qt)."""
# REGISTRO DE CAMBIOS
# - Seguridad: la copia en Drive sube solo el perfil abierto y pide la contraseña
#   maestra. Guardado con .bak, permisos 600 y aviso real si falla. Portapapeles
#   limpio al salir. Datos mostrados como texto plano. Cierre de sesión tras
#   5 minutos sin actividad.
# - «Copia de seguridad» a Google Drive dentro del perfil (ver cloud.py).
# - El botón «Eliminar» de la lista borra la carpeta o la entrada seleccionada.
# - Subcarpetas: cada carpeta puede tener "parent". Se crean desde el panel de la
#   carpeta o con clic derecho. Al eliminar una, su contenido sube un nivel.
# - Textos largos sin espacios se parten y ya no esconden botones ni datos.
# - Se quitó la selección con ratón en campos y notas (copiaba caracteres
#   invisibles); las notas tienen botón «Copiar».
# - La pantalla sin selección muestra los atajos de teclado (F1 los repite).
import base64
import json
import os
import re
import secrets
import string
import sys
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PySide6.QtCore import (QEasingCurve, QEvent, QMimeData, QPoint, QPointF, QPropertyAnimation,
                            QRectF, QSize, Qt, QTimer, Signal)
from PySide6.QtGui import (QColor, QFont, QFontDatabase, QIcon, QKeySequence,
                           QLinearGradient, QPainter, QPainterPath, QPen, QPixmap,
                           QRadialGradient, QShortcut)
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QBoxLayout, QColorDialog, QComboBox, QDialog,
    QFrame, QGraphicsDropShadowEffect, QGraphicsOpacityEffect, QHBoxLayout, QInputDialog,
    QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QProgressBar, QPushButton,
    QScrollArea, QStackedWidget, QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
    QWidget,
)

APP_NAME = "Shadow"
APP_DIR = (Path(sys.executable).resolve().parent if getattr(sys, "frozen", False)
           else Path(__file__).resolve().parent)
VAULT_DIR = APP_DIR  # los perfiles se guardan junto a la aplicación
VERIFY_TEXT = b"shadow-ok"
SYMBOLS = "!@#$%^&*-_=+"
DOT = "•" * 12
CUSTOM_BG = "__custom__"
IDLE_LIMIT = 5 * 60  # segundos sin actividad antes de cerrar la sesión
# formato que Windows respeta para no guardar el dato en el historial (Win+V)
WIN_NO_HISTORY = ('application/x-qt-windows-mime;'
                  'value="ExcludeClipboardContentFromMonitorProcessing"')

# tipo de dato de la entrada -> (nombre, color del icono)
ENTRY_TYPES = {
    "email": ("Correo", "#38bdf8"),
    "banco": ("Banco", "#00f5d4"),
    "redes": ("Redes sociales", "#c084fc"),
    "trabajo": ("Trabajo", "#feca57"),
    "compras": ("Compras", "#ff9f43"),
    "juegos": ("Juegos", "#ff6b8a"),
    "otro": ("Otro", "#7fa4d6"),
}
DEFAULT_TYPE = "otro"

# texto que muestra la ayuda de atajos (F1)
SHORTCUTS_TEXT = (
    "Ctrl+N          Nueva entrada\n"
    "Ctrl+Mayús+N    Nueva carpeta\n"
    "Ctrl+Mayús+D    Eliminar la carpeta seleccionada\n"
    "Ctrl+F          Buscar\n"
    "Ctrl+E          Editar la entrada seleccionada\n"
    "Ctrl+L          Cerrar sesión\n"
    "Ctrl+S          Guardar (dentro del formulario)\n"
    "F1              Mostrar esta lista"
)

# campo adicional -> (nombre sugerido, color del icono)
FIELD_KINDS = {
    "correo": ("Correo electrónico", "#38bdf8"),
    "telefono": ("Teléfono", "#00f5d4"),
    "usuario": ("Usuario", "#feca57"),
    "otro": ("Otro", "#7fa4d6"),
}

# fondos predefinidos para la información de una entrada ("" = predeterminado)
BG_PRESETS = [
    ("Predeterminado", ""),
    ("Azul marino", "#14305e"),
    ("Verde bosque", "#14402f"),
    ("Morado", "#3d2466"),
    ("Vino", "#4a1d2e"),
    ("Ámbar", "#5a4215"),
    ("Gris", "#2e3440"),
    ("Crema", "#f4ecd8"),
    ("Blanco", "#ffffff"),
]

STRENGTH_INFO = {
    0: ("Muy débil", "#ff4d6d"),
    1: ("Muy débil", "#ff4d6d"),
    2: ("Débil", "#ff9f43"),
    3: ("Media", "#feca57"),
    4: ("Buena", "#38bdf8"),
    5: ("Fuerte", "#00f5d4"),
}

# La familia de letra se elige al arrancar (ver pick_font_family).
# Aquí solo van tamaños, pesos y colores para una jerarquía clara.
STYLE = """
* { font-size: 14px; color: #e3f2ff; }
QMainWindow#main, QDialog#dialog {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #02050e, stop:0.5 #061233, stop:1 #0a2358);
}
QWidget { background: transparent; }
QScrollArea { background: transparent; border: none; }
QFrame#card {
    background: rgba(10, 26, 66, 0.55);
    border: 1px solid rgba(0, 200, 255, 0.22);
    border-radius: 18px;
}
QFrame#field {
    background: rgba(8, 24, 62, 0.6);
    border: 1px solid rgba(0, 200, 255, 0.12);
    border-radius: 12px;
}
QLabel#title { font-size: 36px; font-weight: 800; color: #e6fbff; }
QLabel#h1 { font-size: 26px; font-weight: 700; color: #ffffff; }
QLabel#h2 { font-size: 19px; font-weight: 700; color: #ffffff; }
QLabel#brand { font-size: 18px; font-weight: 700; color: #e6fbff; }
QLabel#subtitle { font-size: 14px; color: #a5c3ea; }
QLabel#caption { font-size: 12px; font-weight: 700; color: #9fc3ea; }
QLabel#value { font-size: 16px; font-weight: 500; color: #f0faff; }
QLabel#notes { font-size: 15px; color: #cfe3ff; }
QLabel#error { font-size: 13px; color: #ff6b8a; }
QLabel#toast {
    background: #0a1a3d; border: 1px solid #00c8ff; border-radius: 12px;
    padding: 10px 18px; color: #e6fbff; font-weight: 600;
}
QLineEdit, QComboBox, QTextEdit {
    background: rgba(6, 20, 52, 0.75); border: 1px solid rgba(0, 200, 255, 0.20);
    border-radius: 10px; padding: 10px 14px; selection-background-color: #00c8ff;
    selection-color: #03101f;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus {
    border: 1px solid #00c8ff; background: rgba(0, 200, 255, 0.08);
}
QComboBox::drop-down { border: none; width: 26px; }
QComboBox QAbstractItemView {
    background: #0a1a3d; border: 1px solid #1c3c7a;
    selection-background-color: #00c8ff; selection-color: #03101f; outline: 0; padding: 4px;
}
QMenu {
    background: #0a1a3d; border: 1px solid #1c3c7a; border-radius: 10px; padding: 6px;
}
QMenu::item { padding: 8px 22px; border-radius: 8px; }
QMenu::item:selected { background: rgba(0, 200, 255, 0.22); color: #ffffff; }
QPushButton { border-radius: 10px; padding: 10px 16px; font-weight: 600; }
QPushButton#primary {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00c8ff, stop:1 #2563ff);
    color: #03101f; border: none; font-weight: 800;
}
QPushButton#primary:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #33d6ff, stop:1 #4a7dff);
}
QPushButton#primary:pressed { padding-top: 11px; padding-bottom: 9px; }
QPushButton#ghost { background: rgba(0, 200, 255, 0.08); border: 1px solid rgba(0, 200, 255, 0.22); }
QPushButton#ghost:hover { background: rgba(0, 200, 255, 0.18); }
QPushButton#ghost:checked { background: rgba(0, 200, 255, 0.28); }
QPushButton#danger { background: rgba(255, 77, 109, 0.12); color: #ff8fa3; border: 1px solid rgba(255, 77, 109, 0.35); }
QPushButton#danger:hover { background: #ff4d6d; color: #ffffff; }
QPushButton:disabled { color: rgba(127, 164, 214, 0.35); border-color: rgba(0, 200, 255, 0.08); background: rgba(8, 24, 62, 0.35); }
QPushButton#danger:disabled { color: rgba(255, 143, 163, 0.30); border: 1px solid rgba(255, 77, 109, 0.12); background: rgba(255, 77, 109, 0.04); }
QPushButton#tab { background: transparent; color: #7fa4d6; border: 1px solid transparent; }
QPushButton#tab:hover { color: #ffffff; }
QPushButton#tab:checked {
    background: rgba(0, 200, 255, 0.16); color: #e6fbff; border: 1px solid #00c8ff;
}
QListWidget { background: transparent; border: none; outline: 0; }
QListWidget::item {
    background: rgba(8, 24, 62, 0.5); border-radius: 12px; padding: 8px 12px; margin: 3px 2px;
}
QListWidget::item:hover { background: rgba(0, 200, 255, 0.10); }
QListWidget::item:selected { background: rgba(0, 200, 255, 0.22); color: #ffffff; }
QTreeWidget { background: transparent; border: none; outline: 0; show-decoration-selected: 1; }
QTreeWidget::item { padding: 5px; color: #e3f2ff; }
QTreeWidget::item:hover { background: rgba(0, 200, 255, 0.12); }
QTreeWidget::item:selected { background: #14457f; color: #ffffff; }
QProgressBar { background: rgba(0, 200, 255, 0.10); border: none; border-radius: 3px; }
QProgressBar::chunk { background: #00c8ff; border-radius: 3px; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 4px; }
QScrollBar::handle:vertical { background: rgba(0, 200, 255, 0.30); border-radius: 4px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
QMessageBox { background: #0a1a3d; }
"""


def pick_font_family() -> str:
    """Elige la primera tipografía moderna que exista en el sistema."""
    preferred = ("Segoe UI Variable Text", "Segoe UI", "Inter", "Ubuntu",
                 "Helvetica Neue", "Arial")
    available = set(QFontDatabase.families())
    for name in preferred:
        if name in available:
            return name
    return QApplication.font().family()


def wrap_text(text: str) -> str:
    """Permite que correos, URLs y textos largos se partan en varias líneas
    sin salirse de la tarjeta. Solo afecta a lo que se ve: al copiar se usa el valor original."""
    for ch in "@./-_?&=:":
        text = text.replace(ch, ch + "\u200b")
    # tramos seguidos sin ningún punto de corte: se permite cortar cada 10 caracteres
    return re.sub(r"([^\s\u200b]{10})(?=[^\s\u200b])", "\\1\u200b", text)


def _is_light(hex_color: str) -> bool:
    c = QColor(hex_color)
    lum = 0.2126 * c.redF() + 0.7152 * c.greenF() + 0.0722 * c.blueF()
    return lum > 0.6


def box_style(bg: str) -> str:
    """Estilo de la tarjeta de información con el color elegido.
    El texto cambia a oscuro o claro según el fondo, para que siempre se lea."""
    if not bg:
        return ""
    dark_text = _is_light(bg)
    fg = "#0a1a2e" if dark_text else "#f0faff"
    cap = "#3a5a80" if dark_text else "#9fc3ea"
    border = "rgba(0, 0, 0, 0.18)" if dark_text else "rgba(255, 255, 255, 0.12)"
    return (
        f"QFrame#field {{ background: {bg}; border: 1px solid {border}; border-radius: 12px; }}"
        f"QLabel {{ color: {fg}; background: transparent; }}"
        f"QLabel#caption {{ color: {cap}; }}"
        f"QPushButton {{ color: {fg}; }}"
    )


# ----------------------------------------------------------------- logo
def make_logo(size: int = 96) -> QPixmap:
    """Escudo neón azul con la letra S, dibujado por código (sin archivos externos)."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    c = size / 2

    halo = QRadialGradient(c, c, c)
    halo.setColorAt(0.0, QColor(0, 200, 255, 90))
    halo.setColorAt(0.65, QColor(0, 110, 255, 30))
    halo.setColorAt(1.0, QColor(0, 0, 0, 0))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(halo)
    p.drawEllipse(QPointF(c, c), c, c)

    s = size * 0.36
    path = QPainterPath()
    path.moveTo(c, c - s * 1.10)
    path.lineTo(c + s * 0.90, c - s * 0.55)
    path.lineTo(c + s * 0.90, c + s * 0.10)
    path.quadTo(c + s * 0.90, c + s * 0.90, c, c + s * 1.15)
    path.quadTo(c - s * 0.90, c + s * 0.90, c - s * 0.90, c + s * 0.10)
    path.lineTo(c - s * 0.90, c - s * 0.55)
    path.closeSubpath()

    fill = QLinearGradient(0, c - s, 0, c + s)
    fill.setColorAt(0.0, QColor(18, 70, 170, 235))
    fill.setColorAt(1.0, QColor(4, 14, 48, 245))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(fill)
    p.drawPath(path)

    for width, alpha in ((size * 0.09, 45), (size * 0.05, 110), (max(2, size * 0.02), 255)):
        pen = QPen(QColor(0, 210, 255, alpha), width)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)

    font = QFont(QApplication.font().family(), max(8, int(size * 0.24)), QFont.Weight.Black)
    p.setFont(font)
    p.setPen(QColor(150, 240, 255))
    p.drawText(QRectF(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, "S")
    p.end()
    return pm


def _icon_background(size: int, color: QColor) -> tuple[QPixmap, QPainter, QPen]:
    """Base común de los iconos: fondo redondeado suave y pluma del trazo."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    bg = QColor(color)
    bg.setAlpha(45)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(bg)
    p.drawRoundedRect(QRectF(0, 0, size, size), size * 0.28, size * 0.28)
    pen = QPen(color, max(1.5, size * 0.07))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    return pm, p, pen


# ----------------------------------------------------------------- iconos por tipo de entrada
def make_type_icon(kind: str, size: int = 32) -> QPixmap:
    """Icono dibujado con código para cada tipo de entrada."""
    if kind not in ENTRY_TYPES:
        kind = DEFAULT_TYPE
    color = QColor(ENTRY_TYPES[kind][1])
    pm, p, _pen = _icon_background(size, color)
    s = size
    m = s * 0.22

    if kind == "email":
        p.drawRoundedRect(QRectF(m, s * 0.30, s - 2 * m, s * 0.40), 3, 3)
        p.drawLine(QPointF(m, s * 0.32), QPointF(s / 2, s * 0.52))
        p.drawLine(QPointF(s - m, s * 0.32), QPointF(s / 2, s * 0.52))

    elif kind == "banco":
        roof = QPainterPath()
        roof.moveTo(m, s * 0.40)
        roof.lineTo(s / 2, s * 0.22)
        roof.lineTo(s - m, s * 0.40)
        roof.closeSubpath()
        p.drawPath(roof)
        for x in (0.32, 0.50, 0.68):
            p.drawLine(QPointF(s * x, s * 0.46), QPointF(s * x, s * 0.70))
        p.drawLine(QPointF(m, s * 0.76), QPointF(s - m, s * 0.76))

    elif kind == "redes":
        p.drawEllipse(QRectF(m, m, s - 2 * m, s - 2 * m))
        font = QFont(QApplication.font().family(), max(7, int(s * 0.36)), QFont.Weight.Bold)
        p.setFont(font)
        p.setPen(color)
        p.drawText(QRectF(0, 0, s, s), Qt.AlignmentFlag.AlignCenter, "@")

    elif kind == "trabajo":
        p.drawRoundedRect(QRectF(m, s * 0.38, s - 2 * m, s * 0.40), 3, 3)
        p.drawRoundedRect(QRectF(s * 0.38, s * 0.24, s * 0.24, s * 0.14), 2, 2)
        p.drawLine(QPointF(m, s * 0.52), QPointF(s - m, s * 0.52))

    elif kind == "compras":
        cart = QPainterPath()
        cart.moveTo(s * 0.14, s * 0.28)
        cart.lineTo(s * 0.28, s * 0.28)
        cart.lineTo(s * 0.36, s * 0.62)
        cart.lineTo(s * 0.80, s * 0.62)
        cart.lineTo(s * 0.88, s * 0.36)
        cart.lineTo(s * 0.32, s * 0.36)
        p.drawPath(cart)
        p.setBrush(color)
        p.drawEllipse(QPointF(s * 0.42, s * 0.78), s * 0.06, s * 0.06)
        p.drawEllipse(QPointF(s * 0.74, s * 0.78), s * 0.06, s * 0.06)

    elif kind == "juegos":
        p.drawRoundedRect(QRectF(s * 0.12, s * 0.30, s * 0.76, s * 0.40), s * 0.18, s * 0.18)
        p.drawLine(QPointF(s * 0.28, s * 0.50), QPointF(s * 0.40, s * 0.50))
        p.drawLine(QPointF(s * 0.34, s * 0.44), QPointF(s * 0.34, s * 0.56))
        p.setBrush(color)
        p.drawEllipse(QPointF(s * 0.66, s * 0.46), s * 0.04, s * 0.04)
        p.drawEllipse(QPointF(s * 0.74, s * 0.54), s * 0.04, s * 0.04)

    else:  # otro: llave
        p.drawEllipse(QPointF(s * 0.32, s * 0.50), s * 0.12, s * 0.12)
        p.drawLine(QPointF(s * 0.44, s * 0.50), QPointF(s * 0.80, s * 0.50))
        p.drawLine(QPointF(s * 0.70, s * 0.50), QPointF(s * 0.70, s * 0.62))
        p.drawLine(QPointF(s * 0.78, s * 0.50), QPointF(s * 0.78, s * 0.60))

    p.end()
    return pm


# ----------------------------------------------------------------- iconos de campos adicionales
def make_field_icon(kind: str, size: int = 28) -> QPixmap:
    """Icono para cada tipo de campo adicional: correo, teléfono, usuario u otro."""
    if kind not in FIELD_KINDS and kind != "web":
        kind = "otro"
    color = QColor("#c084fc") if kind == "web" else QColor(FIELD_KINDS[kind][1])
    pm, p, _pen = _icon_background(size, color)
    s = size

    if kind == "web":  # sitio web: globo terráqueo
        p.drawEllipse(QRectF(s * 0.22, s * 0.22, s * 0.56, s * 0.56))
        p.drawLine(QPointF(s * 0.22, s * 0.50), QPointF(s * 0.78, s * 0.50))
        p.drawEllipse(QRectF(s * 0.38, s * 0.22, s * 0.24, s * 0.56))

    elif kind == "correo":
        p.drawRoundedRect(QRectF(s * 0.22, s * 0.30, s * 0.56, s * 0.40), 3, 3)
        p.drawLine(QPointF(s * 0.24, s * 0.32), QPointF(s * 0.50, s * 0.52))
        p.drawLine(QPointF(s * 0.76, s * 0.32), QPointF(s * 0.50, s * 0.52))

    elif kind == "telefono":
        p.drawRoundedRect(QRectF(s * 0.32, s * 0.20, s * 0.36, s * 0.60), 4, 4)
        p.setBrush(color)
        p.drawEllipse(QPointF(s * 0.50, s * 0.70), s * 0.035, s * 0.035)

    elif kind == "usuario":
        p.drawEllipse(QPointF(s * 0.50, s * 0.38), s * 0.12, s * 0.12)
        shoulders = QPainterPath()
        shoulders.moveTo(s * 0.28, s * 0.76)
        shoulders.quadTo(s * 0.50, s * 0.42, s * 0.72, s * 0.76)
        p.drawPath(shoulders)

    else:  # otro: etiqueta
        tag = QPainterPath()
        tag.moveTo(s * 0.22, s * 0.28)
        tag.lineTo(s * 0.56, s * 0.28)
        tag.lineTo(s * 0.78, s * 0.50)
        tag.lineTo(s * 0.56, s * 0.72)
        tag.lineTo(s * 0.22, s * 0.72)
        tag.closeSubpath()
        p.drawPath(tag)
        p.setBrush(color)
        p.drawEllipse(QPointF(s * 0.34, s * 0.50), s * 0.035, s * 0.035)

    p.end()
    return pm


def make_lock_icon(size: int = 28, color: str = "#00f5d4") -> QPixmap:
    """Icono de candado para la contraseña."""
    pm, p, _pen = _icon_background(size, QColor(color))
    s = size
    p.drawRoundedRect(QRectF(s * 0.26, s * 0.46, s * 0.48, s * 0.34), 3, 3)
    shackle = QPainterPath()
    shackle.moveTo(s * 0.34, s * 0.46)
    shackle.lineTo(s * 0.34, s * 0.36)
    shackle.arcTo(QRectF(s * 0.34, s * 0.24, s * 0.32, s * 0.24), 180, -180)
    shackle.lineTo(s * 0.66, s * 0.46)
    p.drawPath(shackle)
    p.setBrush(QColor(color))
    p.drawEllipse(QPointF(s * 0.50, s * 0.63), s * 0.04, s * 0.04)
    p.end()
    return pm


def item_icon(pm: QPixmap) -> QIcon:
    """Icono que conserva sus colores cuando la fila está seleccionada."""
    icon = QIcon(pm)
    icon.addPixmap(pm, QIcon.Mode.Selected)
    return icon


def make_folder_icon(size: int = 28) -> QPixmap:
    """Icono de carpeta para el árbol de entradas."""
    pm, p, _pen = _icon_background(size, QColor("#fbbf24"))
    s = size
    tab = QPainterPath()
    tab.moveTo(s * 0.20, s * 0.34)
    tab.lineTo(s * 0.42, s * 0.34)
    tab.lineTo(s * 0.48, s * 0.42)
    tab.lineTo(s * 0.80, s * 0.42)
    tab.lineTo(s * 0.80, s * 0.72)
    tab.lineTo(s * 0.20, s * 0.72)
    tab.closeSubpath()
    p.drawPath(tab)
    p.end()
    return pm


# ----------------------------------------------------------------- criptografía
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + SYMBOLS
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in SYMBOLS for c in pw)):
            return pw


def strength(pw: str) -> int:
    score = 0
    if len(pw) >= 8:
        score += 1
    if len(pw) >= 12:
        score += 1
    if re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw):
        score += 1
    if re.search(r"\d", pw):
        score += 1
    if re.search(r"[^\w\s]", pw):
        score += 1
    return score


def write_private(path: Path, content: bytes) -> None:
    """Escritura atómica, sincronizada a disco y solo legible por el usuario (600)."""
    tmp = path.with_name(f"{path.name}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            if os.name == "posix":
                os.fchmod(f.fileno(), 0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class Vault:
    """Un perfil = un archivo .shadow cifrado con la contraseña maestra."""

    def __init__(self, path: Path):
        self.path = path
        self.name = path.stem
        self.entries: list[dict] = []
        self.folders: list[dict] = []
        self.salt: bytes | None = None
        self.token: str | None = None
        self.fernet: Fernet | None = None
        self._saved = ("[]", "[]")  # último estado que está en disco

    def _remember(self) -> None:
        self._saved = (json.dumps(self.entries), json.dumps(self.folders))

    def restore(self) -> None:
        """Descarta los cambios en memoria que no llegaron al disco."""
        self.entries, self.folders = (json.loads(s) for s in self._saved)

    @property
    def sidecars(self) -> list[Path]:
        """Archivos auxiliares del perfil (.tmp a secas era el de antes)."""
        names = (f"{self.path.name}.bak", f"{self.path.name}.tmp",
                 f"{self.path.name}.bak.tmp", f"{self.name}.tmp")
        return [self.path.with_name(n) for n in names]

    @staticmethod
    def list_profiles() -> list[str]:
        VAULT_DIR.mkdir(parents=True, exist_ok=True)
        return sorted(p.stem for p in VAULT_DIR.glob("*.shadow"))

    def create(self, password: str) -> None:
        VAULT_DIR.mkdir(parents=True, exist_ok=True)
        self.salt = secrets.token_bytes(16)
        self.fernet = Fernet(derive_key(password, self.salt))
        self.token = self.fernet.encrypt(VERIFY_TEXT).decode()
        self.entries = []
        self.folders = []
        self.save()

    def unlock(self, password: str) -> bool:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        salt = base64.b64decode(data["salt"])
        fernet = Fernet(derive_key(password, salt))
        try:
            if fernet.decrypt(data["token"].encode()) != VERIFY_TEXT:
                return False
            self.entries = json.loads(fernet.decrypt(data["data"].encode()))
            # las carpetas van en un campo aparte: las versiones anteriores lo ignoran
            self.folders = (json.loads(fernet.decrypt(data["folders"].encode()))
                            if "folders" in data else [])
        except InvalidToken:
            return False
        for e in self.entries:  # compatibilidad con entradas antiguas
            e.setdefault("type", DEFAULT_TYPE)
            e.setdefault("fields", [])
            e.setdefault("bg", "")
            e.setdefault("folder", "")
        self.salt, self.token, self.fernet = salt, data["token"], fernet
        self._remember()
        return True

    def save(self) -> None:
        payload = {
            "app": APP_NAME,
            "version": 1,
            "salt": base64.b64encode(self.salt).decode(),
            "token": self.token,
            "data": self.fernet.encrypt(
                json.dumps(self.entries, ensure_ascii=False).encode("utf-8")
            ).decode(),
            "folders": self.fernet.encrypt(
                json.dumps(self.folders, ensure_ascii=False).encode("utf-8")
            ).decode(),
        }
        if self.path.exists():  # respaldo de la versión anterior
            write_private(self.path.with_name(f"{self.path.name}.bak"), self.path.read_bytes())
        write_private(self.path, json.dumps(payload).encode("utf-8"))
        self._remember()


# ----------------------------------------------------------------- utilidades UI
def fade_in(widget: QWidget, duration: int = 260):
    """Animación de aparición para formularios (no se usa en el panel de detalle).
    Detiene la animación anterior antes de empezar otra, para que dos fades
    no peleen por el mismo widget."""
    old = getattr(widget, "_fade_anim", None)
    if old is not None:
        old.stop()
    effect = QGraphicsOpacityEffect(widget)
    widget.setGraphicsEffect(effect)
    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)

    def finish():
        # solo quitamos el efecto si sigue siendo el nuestro
        if widget.graphicsEffect() is effect:
            widget.setGraphicsEffect(None)

    anim.finished.connect(lambda: QTimer.singleShot(0, finish))
    widget._fade_anim = anim  # mantener referencia viva
    anim.start()
    return anim


def message(parent, icon, title: str, text: str,
            buttons=QMessageBox.StandardButton.Ok):
    """Aviso en texto plano: los datos del usuario nunca se interpretan como HTML."""
    box = QMessageBox(icon, title, "", buttons, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setText(text)
    return QMessageBox.StandardButton(box.exec())


def plain_label(text: str = "", parent=None) -> QLabel:
    label = QLabel(parent)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setText(text)
    return label


def clear_layout(layout):
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()
            item.widget().setParent(None)
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())


def update_meter(meter: QProgressBar, label: QLabel, text: str):
    score = strength(text)
    name, color = STRENGTH_INFO[score]
    label.setText(name if text else "")
    label.setStyleSheet(f"color: {color}; font-weight: 700;")
    meter.setStyleSheet(
        "QProgressBar { background: rgba(0,200,255,0.10); border: none; border-radius: 3px; }"
        f"QProgressBar::chunk {{ background: {color}; border-radius: 3px; }}"
    )
    anim = QPropertyAnimation(meter, b"value", meter)
    anim.setDuration(250)
    anim.setStartValue(meter.value())
    anim.setEndValue(score if text else 0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    anim.finished.connect(anim.deleteLater)
    anim.start()


def make_meter():
    meter = QProgressBar()
    meter.setRange(0, 5)
    meter.setTextVisible(False)
    meter.setFixedHeight(6)
    return meter


# ----------------------------------------------------------------- diálogo de entrada
class EntryDialog(QDialog):
    def __init__(self, parent, entry: dict | None = None):
        super().__init__(parent)
        self.setObjectName("dialog")
        self.setWindowTitle("Entrada")
        self.resize(540, 720)
        self.setMinimumSize(400, 420)
        self.entry = entry or {}
        self.result_data: dict | None = None
        self.field_rows: list[dict] = []
        self.bg_value = ""

        # todo el formulario va en un área con desplazamiento: si la ventana se achica, nada se corta
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        root = QVBoxLayout(content)
        root.setContentsMargins(26, 24, 26, 16)
        root.setSpacing(8)
        scroll.setWidget(content)
        outer.addWidget(scroll, 1)

        head = QLabel("Editar entrada" if entry else "Nueva entrada")
        head.setObjectName("h2")
        root.addWidget(head)

        root.addWidget(self._caption("Tipo de entrada"))
        self.type_in = QComboBox()
        for key, (label, _color) in ENTRY_TYPES.items():
            self.type_in.addItem(QIcon(make_type_icon(key, 22)), label, key)
        idx = self.type_in.findData(self.entry.get("type", DEFAULT_TYPE))
        self.type_in.setCurrentIndex(max(idx, 0))
        root.addWidget(self.type_in)

        self.title_in = self._line("Título", self.entry.get("title", ""), root)
        self.user_in = self._line("Usuario", self.entry.get("username", ""), root)

        root.addWidget(self._caption("Contraseña"))
        row = QHBoxLayout()
        row.setSpacing(8)
        lock = QLabel()
        lock.setPixmap(make_lock_icon(30))
        lock.setFixedSize(30, 30)
        self.pw_in = QLineEdit(self.entry.get("password", ""))
        self.pw_in.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw_in.textChanged.connect(lambda t: update_meter(self.meter, self.meter_label, t))
        self.reveal_btn = QPushButton("Ver")
        self.reveal_btn.setObjectName("ghost")
        self.reveal_btn.setCheckable(True)
        self.reveal_btn.toggled.connect(self._toggle_reveal)
        gen_btn = QPushButton("Generar")
        gen_btn.setObjectName("ghost")
        gen_btn.clicked.connect(lambda: self.pw_in.setText(generate_password()))
        row.addWidget(lock)
        row.addWidget(self.pw_in, 1)
        row.addWidget(self.reveal_btn)
        row.addWidget(gen_btn)
        root.addLayout(row)

        self.meter = make_meter()
        self.meter_label = QLabel("")
        self.meter_label.setObjectName("subtitle")
        root.addWidget(self.meter)
        root.addWidget(self.meter_label)
        update_meter(self.meter, self.meter_label, self.pw_in.text())

        # --- campos adicionales, justo debajo de la contraseña
        add_field = QPushButton("+  Agregar campo")
        add_field.setObjectName("ghost")
        add_field.setCursor(Qt.CursorShape.PointingHandCursor)
        add_field.clicked.connect(lambda: self._add_field_row())
        root.addWidget(add_field)

        self.fields_box = QWidget()
        self.fields_layout = QVBoxLayout(self.fields_box)
        self.fields_layout.setContentsMargins(0, 0, 0, 0)
        self.fields_layout.setSpacing(8)
        self.fields_box.setVisible(False)
        root.addWidget(self.fields_box)

        for f in self.entry.get("fields", []):
            self._add_field_row(f.get("kind"), f.get("label", ""), f.get("value", ""))

        self.url_in = self._line("URL", self.entry.get("url", ""), root)

        # --- color de fondo de la información
        root.addWidget(self._caption("Color de fondo de la información"))
        bg_row = QHBoxLayout()
        bg_row.setSpacing(8)
        self.bg_in = QComboBox()
        for name, value in BG_PRESETS:
            self.bg_in.addItem(name, value)
        self.bg_in.addItem("Personalizado", CUSTOM_BG)
        self.bg_preview = QLabel()
        self.bg_preview.setFixedSize(34, 30)
        pick = QPushButton("Elegir color…")
        pick.setObjectName("ghost")
        pick.setCursor(Qt.CursorShape.PointingHandCursor)
        pick.clicked.connect(self._choose_custom_bg)
        bg_row.addWidget(self.bg_in, 1)
        bg_row.addWidget(self.bg_preview)
        bg_row.addWidget(pick)
        root.addLayout(bg_row)
        self._set_bg(self.entry.get("bg", ""))
        self.bg_in.currentIndexChanged.connect(self._on_bg_combo)

        root.addWidget(self._caption("Notas"))
        self.notes_in = QTextEdit()
        self.notes_in.setPlainText(self.entry.get("notes", ""))
        self.notes_in.setMinimumHeight(80)
        self.notes_in.setMaximumHeight(160)
        root.addWidget(self.notes_in)
        root.addStretch(1)

        # botones fijos abajo, siempre visibles
        footer = QHBoxLayout()
        footer.setContentsMargins(26, 10, 26, 20)
        footer.addStretch(1)
        cancel = QPushButton("Cancelar")
        cancel.setObjectName("ghost")
        cancel.clicked.connect(self.reject)
        save = QPushButton("Guardar")
        save.setObjectName("primary")
        save.clicked.connect(self._save)
        footer.addWidget(cancel)
        footer.addWidget(save)
        QShortcut(QKeySequence("Ctrl+S"), self).activated.connect(self._save)
        outer.addLayout(footer)

    def showEvent(self, event):
        super().showEvent(event)
        if not getattr(self, "_animated", False):
            self._animated = True
            self.setWindowOpacity(0.0)
            self._anim = QPropertyAnimation(self, b"windowOpacity", self)
            self._anim.setDuration(220)
            self._anim.setStartValue(0.0)
            self._anim.setEndValue(1.0)
            self._anim.start()

    def _caption(self, text):
        lbl = QLabel(text.upper())
        lbl.setObjectName("caption")
        lbl.setWordWrap(True)
        return lbl

    def _line(self, label, value, layout):
        layout.addWidget(self._caption(label))
        line = QLineEdit(value)
        layout.addWidget(line)
        return line

    def _toggle_reveal(self, on: bool):
        self.pw_in.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password)
        self.reveal_btn.setText("Ocultar" if on else "Ver")

    # --- color de fondo
    def _set_bg(self, value: str):
        value = value or ""
        self.bg_value = value
        self.bg_in.blockSignals(True)
        if value == "":
            self.bg_in.setCurrentIndex(0)
        elif self.bg_in.findData(value) >= 0:
            self.bg_in.setCurrentIndex(self.bg_in.findData(value))
        else:
            self.bg_in.setCurrentIndex(self.bg_in.findData(CUSTOM_BG))
        self.bg_in.blockSignals(False)
        self._update_preview()

    def _update_preview(self):
        color = self.bg_value or "transparent"
        border = "rgba(0,200,255,0.35)"
        self.bg_preview.setStyleSheet(
            f"background: {color}; border: 1px solid {border}; border-radius: 8px;")

    def _on_bg_combo(self, index: int):
        data = self.bg_in.itemData(index)
        if data == CUSTOM_BG:
            self._choose_custom_bg()
        else:
            self.bg_value = data or ""
            self._update_preview()

    def _choose_custom_bg(self):
        start = QColor(self.bg_value) if self.bg_value else QColor("#1e3a6e")
        color = QColorDialog.getColor(start, self, "Color de fondo",
                                     QColorDialog.ColorDialogOption.DontUseNativeDialog)
        if color.isValid():
            self._set_bg(color.name())
        else:
            self._set_bg(self.bg_value)  # cancelado: se mantiene el color anterior

    # --- campos adicionales
    def _add_field_row(self, kind: str | None = None, label: str = "", value: str = ""):
        kind = kind if kind in FIELD_KINDS else "correo"
        frame = QFrame()
        frame.setObjectName("field")
        v = QVBoxLayout(frame)
        v.setContentsMargins(12, 10, 12, 10)
        v.setSpacing(8)

        top = QHBoxLayout()
        top.setSpacing(8)
        kind_in = QComboBox()
        kind_in.setMinimumWidth(120)
        for key, (name, _color) in FIELD_KINDS.items():
            kind_in.addItem(QIcon(make_field_icon(key, 20)), name, key)
        kind_in.setCurrentIndex(max(kind_in.findData(kind), 0))

        label_in = QLineEdit(label)
        label_in.setMinimumWidth(70)
        label_in.setPlaceholderText("Nombre del campo")
        remove = QPushButton("✕")
        remove.setObjectName("danger")
        remove.setCursor(Qt.CursorShape.PointingHandCursor)
        remove.setFixedWidth(40)
        top.addWidget(kind_in)
        top.addWidget(label_in, 1)
        top.addWidget(remove)

        value_in = QLineEdit(value)
        value_in.setPlaceholderText("Valor (correo, número, usuario…)")

        v.addLayout(top)
        v.addWidget(value_in)

        row = {"frame": frame, "kind": kind_in, "label": label_in,
               "value": value_in, "default": ""}
        if not label:
            default = FIELD_KINDS[kind][0]
            label_in.setText(default)
            row["default"] = default
        kind_in.currentIndexChanged.connect(lambda _i, r=row: self._on_kind_changed(r))
        remove.clicked.connect(lambda _=False, r=row: self._remove_field_row(r))

        self.fields_layout.addWidget(frame)
        self.field_rows.append(row)
        self.fields_box.setVisible(True)
        value_in.setFocus()

    def _on_kind_changed(self, row: dict):
        """Si el nombre del campo no fue escrito a mano, lo cambia por el sugerido del nuevo tipo."""
        new_default = FIELD_KINDS[row["kind"].currentData()][0]
        if row["label"].text().strip() in ("", row["default"]):
            row["label"].setText(new_default)
            row["default"] = new_default

    def _remove_field_row(self, row: dict):
        self.fields_layout.removeWidget(row["frame"])
        row["frame"].hide()
        row["frame"].deleteLater()
        if row in self.field_rows:
            self.field_rows.remove(row)
        self.fields_box.setVisible(bool(self.field_rows))

    def _collect_fields(self) -> list[dict]:
        out = []
        for r in self.field_rows:
            value = r["value"].text().strip()
            if not value:
                continue  # campos vacíos no se guardan
            kind = r["kind"].currentData() or "otro"
            label = r["label"].text().strip() or FIELD_KINDS[kind][0]
            out.append({"kind": kind, "label": label, "value": value})
        return out

    def _save(self):
        title = self.title_in.text().strip()
        if not title:
            QMessageBox.warning(self, "Falta dato", "El título es obligatorio.")
            return
        self.result_data = {
            "id": self.entry.get("id") or secrets.token_hex(8),
            "type": self.type_in.currentData() or DEFAULT_TYPE,
            "title": title,
            "username": self.user_in.text().strip(),
            "password": self.pw_in.text(),
            "fields": self._collect_fields(),
            "bg": self.bg_value,
            "url": self.url_in.text().strip(),
            "notes": self.notes_in.toPlainText().strip(),
        }
        self.accept()


# ----------------------------------------------------------------- diálogo de borrado de perfil
class DeleteProfileDialog(QDialog):
    def __init__(self, parent, profile_name: str):
        super().__init__(parent)
        self.setObjectName("dialog")
        self.setWindowTitle("Borrar perfil")
        self.setMinimumWidth(320)
        self.vault_path = VAULT_DIR / f"{profile_name}.shadow"
        self.profile_name = profile_name

        root = QVBoxLayout(self)
        root.setContentsMargins(26, 24, 26, 22)
        root.setSpacing(10)

        head = QLabel("Borrar perfil")
        head.setObjectName("h2")
        warn = plain_label(f"Se eliminará «{profile_name}» con todas sus entradas. "
                           "Esta acción no se puede deshacer. Las copias en Drive no se borran.")
        warn.setObjectName("notes")
        warn.setWordWrap(True)
        root.addWidget(head)
        root.addWidget(warn)

        cap = QLabel("CONTRASEÑA MAESTRA DEL PERFIL")
        cap.setObjectName("caption")
        cap.setWordWrap(True)
        root.addWidget(cap)
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText("Escribe la contraseña para confirmar")
        self.pw.returnPressed.connect(self._confirm)
        root.addWidget(self.pw)

        self.error = QLabel("")
        self.error.setObjectName("error")
        self.error.setWordWrap(True)
        root.addWidget(self.error)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancelar")
        cancel.setObjectName("ghost")
        cancel.clicked.connect(self.reject)
        delete = QPushButton("Borrar perfil")
        delete.setObjectName("danger")
        delete.clicked.connect(self._confirm)
        buttons.addWidget(cancel)
        buttons.addWidget(delete)
        root.addLayout(buttons)

    def _confirm(self):
        vault = Vault(self.vault_path)
        try:
            ok = vault.unlock(self.pw.text())
        except (OSError, ValueError, KeyError):
            ok = False
        if not ok:
            self.pw.clear()
            self.error.setText("Contraseña incorrecta. No se borró nada.")
            return
        try:
            for extra in vault.sidecars:
                extra.unlink(missing_ok=True)
            self.vault_path.unlink()
        except OSError as ex:
            message(self, QMessageBox.Icon.Critical, "Error", f"No se pudo borrar:\n{ex}")
            return
        self.accept()


# ----------------------------------------------------------------- pantalla de acceso
class AuthPage(QWidget):
    unlocked = Signal(object)

    def __init__(self):
        super().__init__()
        # con desplazamiento: en ventanas bajas el formulario no se aplasta
        page_box = QVBoxLayout(self)
        page_box.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        host = QWidget()
        outer = QVBoxLayout(host)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        scroll.setWidget(host)
        page_box.addWidget(scroll)

        card = QFrame()
        card.setObjectName("card")
        card.setMinimumWidth(300)
        card.setMaximumWidth(440)
        glow = QGraphicsDropShadowEffect(card)
        glow.setBlurRadius(70)
        glow.setOffset(0, 10)
        glow.setColor(QColor(0, 160, 255, 110))
        card.setGraphicsEffect(glow)
        outer.addWidget(card)

        lay = QVBoxLayout(card)
        lay.setContentsMargins(36, 32, 36, 30)
        lay.setSpacing(10)

        logo = QLabel()
        logo.setPixmap(make_logo(96))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = QLabel("SHADOW")
        title.setObjectName("title")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub = QLabel("Tus datos, cifrados y solo tuyos")
        sub.setObjectName("subtitle")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub.setWordWrap(True)
        lay.addWidget(logo)
        lay.addWidget(title)
        lay.addWidget(sub)
        lay.addSpacing(10)

        tabs = QHBoxLayout()
        tabs.setSpacing(6)
        self.tab_login = QPushButton("Ingresar")
        self.tab_create = QPushButton("Crear perfil")
        for btn, mode in ((self.tab_login, "login"), (self.tab_create, "create")):
            btn.setObjectName("tab")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, m=mode: self.set_mode(m))
            tabs.addWidget(btn)
        lay.addLayout(tabs)

        self.form_host = QWidget()
        self.form = QVBoxLayout(self.form_host)
        self.form.setContentsMargins(0, 8, 0, 0)
        self.form.setSpacing(10)
        lay.addWidget(self.form_host)

        self.error = plain_label()
        self.error.setObjectName("error")
        self.error.setWordWrap(True)
        self.error.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.error)

        self.set_mode("login" if Vault.list_profiles() else "create")

    def set_mode(self, mode: str):
        self.tab_login.setChecked(mode == "login")
        self.tab_create.setChecked(mode == "create")
        clear_layout(self.form)
        self.error.setText("")
        if mode == "login":
            self._build_login()
        else:
            self._build_create()
        fade_in(self.form_host)

    def _build_login(self):
        profiles = Vault.list_profiles()
        if not profiles:
            hint = QLabel("Aún no hay perfiles. Crea uno primero.")
            hint.setObjectName("subtitle")
            hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
            hint.setWordWrap(True)
            self.form.addWidget(hint)
            return
        self.profile = QComboBox()
        self.profile.addItems(profiles)
        self.pw = QLineEdit()
        self.pw.setPlaceholderText("Contraseña maestra")
        self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.returnPressed.connect(self._login)

        btn = QPushButton("Desbloquear")
        btn.setObjectName("primary")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.clicked.connect(self._login)

        delete_btn = QPushButton("Borrar perfil")
        delete_btn.setObjectName("danger")
        delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        delete_btn.clicked.connect(self._delete_profile)

        row = QHBoxLayout()
        row.addWidget(btn, 1)
        row.addWidget(delete_btn)

        self.form.addWidget(self.profile)
        self.form.addWidget(self.pw)
        self.form.addLayout(row)
        self.pw.setFocus()

    def _login(self):
        vault = Vault(VAULT_DIR / f"{self.profile.currentText()}.shadow")
        try:
            ok = vault.unlock(self.pw.text())
        except (OSError, ValueError, KeyError):
            ok = False
        if ok:
            self.unlocked.emit(vault)
        else:
            self.pw.clear()
            self.error.setText("Contraseña incorrecta o perfil dañado")
            fade_in(self.error, 200)

    def _delete_profile(self):
        name = self.profile.currentText()
        if not name:
            return
        dlg = DeleteProfileDialog(self, name)
        if dlg.exec():
            self.set_mode("login" if Vault.list_profiles() else "create")

    def _build_create(self):
        self.name_in = QLineEdit()
        self.name_in.setPlaceholderText("Nombre del perfil")
        self.pw1 = QLineEdit()
        self.pw1.setPlaceholderText("Contraseña maestra (mín. 8 caracteres)")
        self.pw1.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw2 = QLineEdit()
        self.pw2.setPlaceholderText("Repite la contraseña")
        self.pw2.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw2.returnPressed.connect(self._create)

        self.meter = make_meter()
        self.meter_label = QLabel("")
        self.meter_label.setObjectName("subtitle")
        self.pw1.textChanged.connect(lambda t: update_meter(self.meter, self.meter_label, t))

        btn = QPushButton("Crear perfil")
        btn.setObjectName("primary")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.clicked.connect(self._create)

        for w in (self.name_in, self.pw1, self.pw2, self.meter, self.meter_label, btn):
            self.form.addWidget(w)
        self.name_in.setFocus()

    def _create(self):
        name = self.name_in.text().strip()
        pw1, pw2 = self.pw1.text(), self.pw2.text()
        if not re.fullmatch(r"[\w \-]{1,40}", name):
            msg = "Nombre inválido: usa letras, números, espacios o guiones."
        elif len(pw1) < 8:
            msg = "La contraseña debe tener al menos 8 caracteres."
        elif pw1 != pw2:
            msg = "Las contraseñas no coinciden."
        elif (VAULT_DIR / f"{name}.shadow").exists():
            msg = "Ya existe un perfil con ese nombre."
        else:
            vault = Vault(VAULT_DIR / f"{name}.shadow")
            try:
                vault.create(pw1)
            except OSError as ex:
                msg = f"No se pudo crear el perfil: {ex.strerror or ex}"
            else:
                self.unlocked.emit(vault)
                return
        self.error.setText(msg)
        fade_in(self.error, 200)


# ----------------------------------------------------------------- panel de detalle
class EntryDetail(QWidget):
    """Panel de detalle. Se crea de nuevo cada vez que cambia la selección."""

    def __init__(self, page: "VaultPage", entry: dict | None):
        super().__init__(page)
        self.page = page
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        if entry is None:
            self._build_empty(root)
        else:
            self._build_entry(root, entry)

    def _build_empty(self, root: QVBoxLayout):
        root.addStretch(1)
        logo = QLabel()
        logo.setPixmap(make_logo(72))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(logo)
        lbl = QLabel("Selecciona una entrada o crea una nueva")
        lbl.setObjectName("subtitle")
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lbl.setWordWrap(True)
        root.addWidget(lbl)
        root.addSpacing(8)
        for line in SHORTCUTS_TEXT.splitlines():
            keys, desc = re.split(r"\s{2,}", line, maxsplit=1)
            row = QHBoxLayout()
            row.setSpacing(12)
            k = QLabel(keys)
            k.setObjectName("caption")
            k.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            d = QLabel(desc)
            d.setObjectName("subtitle")
            d.setWordWrap(True)
            row.addWidget(k, 2)
            row.addWidget(d, 3)
            root.addLayout(row)
        hint = QLabel("Pulsa F1 para volver a ver los atajos.")
        hint.setObjectName("notes")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint.setWordWrap(True)
        root.addWidget(hint)
        root.addStretch(1)

    def _build_entry(self, root: QVBoxLayout, entry: dict):
        t = entry.get("type", DEFAULT_TYPE)
        bg = entry.get("bg", "")

        head = QHBoxLayout()
        head.setSpacing(12)
        icon = QLabel()
        icon.setPixmap(make_type_icon(t, 44))
        icon.setFixedSize(44, 44)
        head.addWidget(icon, 0, Qt.AlignmentFlag.AlignTop)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        title = plain_label(wrap_text(entry["title"]))
        title.setObjectName("h1")
        title.setWordWrap(True)
        kind_text = ENTRY_TYPES.get(t, ENTRY_TYPES[DEFAULT_TYPE])[0].upper()
        folder_name = self.page._folder_name(entry.get("folder", ""))
        if folder_name:
            kind_text += f"  ·  CARPETA {folder_name.upper()}"
        kind = plain_label(wrap_text(kind_text))
        kind.setObjectName("caption")
        kind.setWordWrap(True)
        titles.addWidget(title)
        titles.addWidget(kind)
        head.addLayout(titles, 1)
        root.addLayout(head)
        root.addSpacing(8)

        self._field(root, "Usuario", entry.get("username", ""), "Usuario copiado",
                    icon_kind="usuario", bg=bg)
        self._password_field(root, entry.get("password", ""), bg=bg)
        for f in entry.get("fields", []):
            self._field(root, f.get("label", ""), f.get("value", ""),
                        f"{f.get('label', 'Campo')} copiado", icon_kind=f.get("kind"), bg=bg)
        self._field(root, "Sitio web", entry.get("url", ""), "URL copiada",
                    icon_kind="web", bg=bg)

        cap = QLabel("NOTAS")
        cap.setObjectName("caption")
        root.addWidget(cap)
        notes = plain_label(wrap_text(entry.get("notes") or "—"))
        notes.setObjectName("notes")
        notes.setWordWrap(True)
        root.addWidget(notes)
        if entry.get("notes"):
            copy_notes = QPushButton("Copiar notas")
            copy_notes.setObjectName("ghost")
            copy_notes.setCursor(Qt.CursorShape.PointingHandCursor)
            copy_notes.clicked.connect(
                lambda _=False, v=entry["notes"]: self.page.win.copy_text(v, "Notas copiadas"))
            root.addWidget(copy_notes, 0, Qt.AlignmentFlag.AlignLeft)
        root.addStretch(1)

        edit = QPushButton("Editar")
        edit.setObjectName("ghost")
        edit.setCursor(Qt.CursorShape.PointingHandCursor)
        edit.clicked.connect(lambda: self.page.edit_entry(entry["id"]))
        delete = QPushButton("Eliminar")
        delete.setObjectName("danger")
        delete.setCursor(Qt.CursorShape.PointingHandCursor)
        delete.clicked.connect(lambda: self.page.delete_entry(entry["id"]))
        root.addWidget(ButtonBar(edit, delete))

    def _field(self, root: QVBoxLayout, label: str, value: str, copy_msg: str | None,
               icon_kind: str | None = None, bg: str = ""):
        box = QFrame(self)
        box.setObjectName("field")
        if bg:
            box.setStyleSheet(box_style(bg))
        h = QHBoxLayout(box)
        h.setContentsMargins(16, 10, 12, 10)
        h.setSpacing(12)

        # el icono ocupa siempre su espacio, así todos los textos quedan alineados
        ic = QLabel(box)
        ic.setFixedSize(28, 28)
        if icon_kind:
            ic.setPixmap(make_field_icon(icon_kind, 28))
        h.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)

        text = QWidget(box)
        col = QVBoxLayout(text)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(2)
        cap = plain_label(wrap_text(label.upper()), text)
        cap.setObjectName("caption")
        cap.setWordWrap(True)
        val = plain_label(wrap_text(value) if value else "—", text)
        val.setObjectName("value")
        val.setWordWrap(True)
        col.addWidget(cap)
        col.addWidget(val)
        h.addWidget(text, 1)
        if value and copy_msg:
            btn = QPushButton("Copiar", box)
            btn.setObjectName("ghost")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, v=value: self.page.win.copy_text(v, copy_msg))
            h.addWidget(btn, 0, Qt.AlignmentFlag.AlignTop)
        root.addWidget(box)

    def _password_field(self, root: QVBoxLayout, pw: str, bg: str = ""):
        box = QFrame(self)
        box.setObjectName("field")
        if bg:
            box.setStyleSheet(box_style(bg))
        h = QHBoxLayout(box)
        h.setContentsMargins(16, 10, 12, 10)
        h.setSpacing(12)

        ic = QLabel(box)
        ic.setFixedSize(28, 28)
        ic.setPixmap(make_lock_icon(28))
        h.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)

        text = QWidget(box)
        col = QVBoxLayout(text)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(2)
        cap = QLabel("CONTRASEÑA", text)
        cap.setObjectName("caption")
        val = plain_label(DOT if pw else "—", text)
        val.setObjectName("value")
        val.setWordWrap(True)
        col.addWidget(cap)
        col.addWidget(val)
        h.addWidget(text, 1)

        reveal = QPushButton("Ver", box)
        reveal.setObjectName("ghost")
        reveal.setCheckable(True)
        reveal.setCursor(Qt.CursorShape.PointingHandCursor)

        def toggle(on: bool):
            if pw:
                val.setText(wrap_text(pw) if on else DOT)
            reveal.setText("Ocultar" if on else "Ver")

        reveal.toggled.connect(toggle)
        h.addWidget(reveal, 0, Qt.AlignmentFlag.AlignTop)
        if pw:
            copy = QPushButton("Copiar", box)
            copy.setObjectName("ghost")
            copy.setCursor(Qt.CursorShape.PointingHandCursor)
            copy.clicked.connect(lambda _=False, v=pw: self.page.win.copy_text(v, "Contraseña copiada"))
            h.addWidget(copy, 0, Qt.AlignmentFlag.AlignTop)
        root.addWidget(box)


# ----------------------------------------------------------------- pantalla principal
KEY_ROLE = Qt.ItemDataRole.UserRole  # cada fila guarda "f:<id>" (carpeta) o "e:<id>" (entrada)


def _key_of(item) -> str:
    return (item.data(0, KEY_ROLE) or "") if item is not None else ""


class EntryTree(QTreeWidget):
    """Carpetas y entradas en un árbol. Arrastra una entrada sobre una carpeta para
    moverla; si la sueltas fuera de las carpetas, queda sin carpeta."""

    moved = Signal(str, str)  # id de la entrada, id de la carpeta ("" = sin carpeta)

    def __init__(self):
        super().__init__()
        self.setHeaderHidden(True)
        self.setColumnCount(1)
        self.setIndentation(16)
        self.setIconSize(QSize(28, 28))
        self.setWordWrap(True)
        self.setAnimated(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setDragEnabled(True)
        self.setAcceptDrops(True)
        self.setDropIndicatorShown(True)
        self.setDragDropMode(QAbstractItemView.DragDropMode.DragDrop)

    def _dragging_entry(self, event) -> bool:
        return event.source() is self and _key_of(self.currentItem()).startswith("e:")

    def startDrag(self, supported_actions):
        if _key_of(self.currentItem()).startswith("e:"):  # las carpetas no se arrastran
            super().startDrag(supported_actions)

    def dragEnterEvent(self, event):
        if self._dragging_entry(event):
            event.setDropAction(Qt.DropAction.MoveAction)
            event.accept()
        else:
            event.ignore()

    def dragMoveEvent(self, event):
        self.dragEnterEvent(event)

    def dropEvent(self, event):
        if not self._dragging_entry(event):
            event.ignore()
            return
        entry_id = _key_of(self.currentItem())[2:]
        target = self.itemAt(event.position().toPoint())
        folder_id = ""
        if target is not None:
            folder_item = target if _key_of(target).startswith("f:") else target.parent()
            if folder_item is not None and _key_of(folder_item).startswith("f:"):
                folder_id = _key_of(folder_item)[2:]
        event.setDropAction(Qt.DropAction.MoveAction)
        event.accept()
        # Qt todavía está cerrando el arrastre: el árbol se reconstruye después
        QTimer.singleShot(0, lambda: self.moved.emit(entry_id, folder_id))


class FolderDetail(QWidget):
    """Panel de una carpeta: cuántas entradas tiene y acciones rápidas."""

    def __init__(self, page: "VaultPage", folder: dict):
        super().__init__(page)
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)

        head = QHBoxLayout()
        head.setSpacing(12)
        icon = QLabel()
        icon.setPixmap(make_folder_icon(44))
        icon.setFixedSize(44, 44)
        head.addWidget(icon, 0, Qt.AlignmentFlag.AlignTop)
        titles = QVBoxLayout()
        titles.setSpacing(0)
        title = plain_label(wrap_text(folder["name"]))
        title.setObjectName("h1")
        title.setWordWrap(True)
        n = sum(1 for e in page.vault.entries if e.get("folder") == folder["id"])
        kind = QLabel(f"CARPETA  ·  {n} {'entrada' if n == 1 else 'entradas'}")
        kind.setObjectName("caption")
        titles.addWidget(title)
        titles.addWidget(kind)
        head.addLayout(titles, 1)
        root.addLayout(head)
        root.addSpacing(8)

        hint = QLabel("Arrastra aquí las entradas de la lista para moverlas a esta carpeta. "
                      "También puedes usar clic derecho → Mover a.")
        hint.setObjectName("notes")
        hint.setWordWrap(True)
        root.addWidget(hint)
        root.addStretch(1)

        sub = QPushButton("+  Subcarpeta aquí")
        sub.setObjectName("ghost")
        sub.setCursor(Qt.CursorShape.PointingHandCursor)
        sub.clicked.connect(lambda: page.new_folder(folder["id"]))
        root.addWidget(sub, 0, Qt.AlignmentFlag.AlignLeft)

        new = QPushButton("+  Nueva entrada aquí")
        new.setObjectName("ghost")
        new.setCursor(Qt.CursorShape.PointingHandCursor)
        new.clicked.connect(page.new_entry)
        delete = QPushButton("Eliminar carpeta")
        delete.setObjectName("danger")
        delete.setCursor(Qt.CursorShape.PointingHandCursor)
        delete.clicked.connect(lambda: page.delete_folder(folder["id"]))
        root.addWidget(ButtonBar(new, delete))


class ButtonBar(QWidget):
    """Dos botones en los extremos; se apilan si no caben en una fila."""

    def __init__(self, first: QPushButton, second: QPushButton):
        super().__init__()
        self.buttons = (first, second)
        self.box = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self.box.setContentsMargins(0, 0, 0, 0)
        self.box.setSpacing(8)
        self.box.addWidget(first)
        self.box.addStretch(1)
        self.box.addWidget(second)

    def minimumSizeHint(self):
        widest = max(b.sizeHint().width() for b in self.buttons)
        return QSize(widest, super().minimumSizeHint().height())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        needed = sum(b.sizeHint().width() for b in self.buttons) + 16
        direction = (QBoxLayout.Direction.TopToBottom if self.width() < needed
                     else QBoxLayout.Direction.LeftToRight)
        if self.box.direction() != direction:
            self.box.setDirection(direction)
            self.updateGeometry()


class VaultPage(QWidget):
    def __init__(self, vault: Vault, window: "ShadowWindow"):
        super().__init__()
        self.vault = vault
        self.win = window
        self.selected: str | None = None         # entrada seleccionada
        self.selected_folder: str | None = None  # carpeta seleccionada

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(16)

        top = QFrame()
        top.setObjectName("card")
        tl = QVBoxLayout(top)
        tl.setContentsMargins(18, 12, 18, 12)
        tl.setSpacing(10)
        row = QHBoxLayout()
        row.setSpacing(12)
        mark = QLabel()
        mark.setPixmap(make_logo(38))
        brand = plain_label(wrap_text(vault.name))
        brand.setObjectName("brand")
        brand.setWordWrap(True)
        add = QPushButton("+  Nueva")
        add.setObjectName("primary")
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.setToolTip("Nueva entrada (Ctrl+N)")
        add.clicked.connect(self.new_entry)
        lock = QPushButton("Cerrar sesión")
        lock.setObjectName("ghost")
        lock.setCursor(Qt.CursorShape.PointingHandCursor)
        lock.setToolTip("Cerrar sesión y volver al inicio (Ctrl+L)")
        lock.clicked.connect(self.win.lock)
        row.addWidget(mark)
        row.addWidget(brand, 1)
        backup = self.backup_btn = QPushButton("Copia en Drive")
        backup.setObjectName("ghost")
        backup.setCursor(Qt.CursorShape.PointingHandCursor)
        backup.setToolTip("Sube este perfil, cifrado, a tu Google Drive")
        backup.clicked.connect(self._confirm_backup)
        row.addWidget(add)
        row.addWidget(backup)
        row.addWidget(lock)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Buscar por título, usuario, URL, tipo, carpeta o campos…  (Ctrl+F)")
        self.search.textChanged.connect(self.refresh)
        tl.addLayout(row)
        tl.addWidget(self.search)
        root.addWidget(top)

        body = QHBoxLayout()
        body.setSpacing(16)
        self.body = body

        left = QFrame()
        left.setObjectName("card")
        left.setMinimumWidth(200)
        left.setMaximumWidth(380)
        self.left_card = left
        ll = QVBoxLayout(left)
        ll.setContentsMargins(12, 12, 12, 12)
        ll.setSpacing(10)
        tools = QHBoxLayout()
        tools.setSpacing(8)
        self.new_folder_btn = QPushButton("+  Carpeta")
        self.new_folder_btn.setObjectName("ghost")
        self.new_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.new_folder_btn.setToolTip("Nueva carpeta (Ctrl+Mayús+N)")
        self.new_folder_btn.clicked.connect(lambda: self.new_folder())
        self.del_folder_btn = QPushButton("Eliminar")
        self.del_folder_btn.setObjectName("danger")
        self.del_folder_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.del_folder_btn.setToolTip("Eliminar la carpeta o entrada seleccionada")
        self.del_folder_btn.setEnabled(False)
        self.del_folder_btn.clicked.connect(lambda: self._delete_selected())
        tools.addWidget(self.new_folder_btn)
        tools.addWidget(self.del_folder_btn)
        tools.addStretch(1)
        ll.addLayout(tools)

        self.tree = EntryTree()
        self.tree.moved.connect(self._move_entry)
        self.tree.currentItemChanged.connect(self._on_current_changed)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_menu)
        ll.addWidget(self.tree, 1)
        self.empty_hint = QLabel()
        self.empty_hint.setObjectName("subtitle")
        self.empty_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_hint.setWordWrap(True)
        self.empty_hint.hide()
        ll.addWidget(self.empty_hint, 1)

        right = QFrame()
        right.setObjectName("card")
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        # el detalle va dentro de un área con desplazamiento: si la ventana se achica, todo sigue legible
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        rl.addWidget(self.detail_scroll)
        self.detail: QWidget | None = None

        body.addWidget(left, 0)
        body.addWidget(right, 1)
        root.addLayout(body, 1)

        self.refresh()
        self.show_empty()

        # atajos de teclado
        self._shortcut("Ctrl+N", self.new_entry)
        self._shortcut("Ctrl+Shift+N", lambda: self.new_folder())
        self._shortcut("Ctrl+Shift+D", self.delete_folder)
        self._shortcut("Ctrl+F", self._focus_search)
        self._shortcut("Ctrl+L", self.win.lock)
        self._shortcut("Ctrl+E", self._edit_selected)
        self._shortcut("F1", self._show_shortcuts)

    def _confirm_backup(self):
        dlg = QInputDialog(self)
        dlg.setObjectName("dialog")
        dlg.setWindowTitle("Copia de seguridad")
        dlg.setLabelText("Contraseña maestra:")
        dlg.setTextEchoMode(QLineEdit.EchoMode.Password)
        if not dlg.exec():
            return
        try:
            ok = Vault(self.vault.path).unlock(dlg.textValue())
        except (OSError, ValueError, KeyError):
            ok = False
        if not ok:
            self.win.toast("Contraseña incorrecta. No se hizo la copia.")
            return
        self.win.start_backup(self.vault.path)

    def _shortcut(self, keys: str, slot):
        sc = QShortcut(QKeySequence(keys), self)
        sc.activated.connect(slot)
        return sc

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._apply_layout(self.width() < 720)
        compact = self.height() < 560
        margin = 10 if compact else 20
        self.layout().setContentsMargins(margin, margin, margin, margin)
        self.layout().setSpacing(8 if compact else 16)
        self.body.setSpacing(8 if compact else 16)
        if self._narrow:  # la lista toma una parte proporcional del alto
            self.left_card.setMaximumHeight(max(140, int(self.height() * 0.32)))
        self.backup_btn.setText("Copia" if self._narrow else "Copia en Drive")
        self.search.setPlaceholderText(
            "Buscar…  (Ctrl+F)" if self._narrow
            else "Buscar por título, usuario, URL, tipo, carpeta o campos…  (Ctrl+F)")

    def _apply_layout(self, narrow: bool):
        """Con ventana estrecha la lista pasa arriba y el detalle ocupa todo el ancho."""
        if getattr(self, "_narrow", None) == narrow:
            return
        self._narrow = narrow
        if narrow:
            self.body.setDirection(QBoxLayout.Direction.TopToBottom)
            self.left_card.setMinimumWidth(0)
            self.left_card.setMaximumWidth(16777215)
        else:
            self.body.setDirection(QBoxLayout.Direction.LeftToRight)
            self.left_card.setMinimumWidth(200)
            self.left_card.setMaximumWidth(380)
            self.left_card.setMaximumHeight(16777215)

    # --- búsqueda y datos
    def _find(self, entry_id):
        return next((e for e in self.vault.entries if e["id"] == entry_id), None)

    def _folder(self, folder_id):
        return next((f for f in self.vault.folders if f["id"] == folder_id), None)

    def _folder_name(self, folder_id: str) -> str:
        """Ruta completa de la carpeta: «Padre / Hija»."""
        names, seen = [], set()
        f = self._folder(folder_id)
        while f and f["id"] not in seen:
            seen.add(f["id"])
            names.append(f["name"])
            f = self._folder(f.get("parent", ""))
        return " / ".join(reversed(names))

    def _parent_of(self, folder: dict) -> str:
        parent = folder.get("parent", "")
        return parent if self._folder(parent) else ""

    def _subfolders(self, parent_id: str) -> list[dict]:
        return sorted((f for f in self.vault.folders if self._parent_of(f) == parent_id),
                      key=lambda f: f["name"].lower())

    def _default_folder(self) -> str:
        """Carpeta donde se crea una entrada nueva: la carpeta abierta o la de la entrada seleccionada."""
        if self.selected_folder:
            return self.selected_folder
        if self.selected:
            e = self._find(self.selected)
            if e:
                return e.get("folder", "")
        return ""

    def _find_item(self, key: str):
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            item = stack.pop()
            if _key_of(item) == key:
                return item
            stack.extend(item.child(i) for i in range(item.childCount()))
        return None

    def _add_entry_item(self, parent, e: dict):
        t = e.get("type", DEFAULT_TYPE)
        item = QTreeWidgetItem(parent)
        item.setText(0, f"{e['title']}\n{e.get('username', '') or '—'}")
        item.setIcon(0, item_icon(make_type_icon(t, 28)))
        item.setData(0, KEY_ROLE, f"e:{e['id']}")
        item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                      | Qt.ItemFlag.ItemIsDragEnabled)

    # --- lista
    def refresh(self):
        q = self.search.text().strip().lower()
        valid = {f["id"] for f in self.vault.folders}

        def matches(e: dict) -> bool:
            if not q:
                return True
            t = e.get("type", DEFAULT_TYPE)
            parts = [e.get("title", ""), e.get("username", ""), e.get("url", ""),
                     ENTRY_TYPES.get(t, ENTRY_TYPES[DEFAULT_TYPE])[0],
                     self._folder_name(e.get("folder", ""))]
            for f in e.get("fields", []):
                parts.append(f.get("label", ""))
                parts.append(f.get("value", ""))
            return q in " ".join(parts).lower()

        self.tree.blockSignals(True)
        self.tree.clear()
        def build(parent_item, parent_id: str, forced: bool) -> int:
            """Agrega las subcarpetas de parent_id y devuelve cuántas entradas muestran."""
            total = 0
            for f in self._subfolders(parent_id):
                # si el nombre de la carpeta coincide, se muestra todo su contenido
                folder_match = forced or (bool(q) and q in f["name"].lower())
                members = [e for e in self.vault.entries if e.get("folder") == f["id"]]
                visible = members if (not q or folder_match) else [e for e in members if matches(e)]
                item = QTreeWidgetItem()
                count = len(visible) + build(item, f["id"], folder_match)
                if q and not folder_match and not visible and not item.childCount():
                    continue
                item.setText(0, f"{f['name']}  ·  {count}")
                item.setIcon(0, item_icon(make_folder_icon(28)))
                item.setData(0, KEY_ROLE, f"f:{f['id']}")
                item.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                              | Qt.ItemFlag.ItemIsDropEnabled)
                for e in sorted(visible, key=lambda e: e["title"].lower()):
                    self._add_entry_item(item, e)
                if parent_item is None:
                    self.tree.addTopLevelItem(item)
                else:
                    parent_item.addChild(item)
                total += count
            return total

        build(None, "", False)
        self.tree.expandAll()
        unfiled = [e for e in self.vault.entries if e.get("folder", "") not in valid and matches(e)]
        for e in sorted(unfiled, key=lambda e: e["title"].lower()):
            self._add_entry_item(self.tree, e)
        self.tree.blockSignals(False)

        # restaurar la selección
        if self.selected:
            target = self._find_item(f"e:{self.selected}")
        elif self.selected_folder:
            target = self._find_item(f"f:{self.selected_folder}")
        else:
            target = None
        if target is not None:
            self.tree.setCurrentItem(target)

        has = self.tree.topLevelItemCount() > 0
        self.tree.setVisible(has)
        self.empty_hint.setVisible(not has)
        if not has:
            if q:
                self.empty_hint.setText("Sin resultados para tu búsqueda.")
            else:
                self.empty_hint.setText("Aún no hay entradas.\nPulsa Ctrl+N o «+ Nueva» para crear la primera.")

    def _on_current_changed(self, current, _previous):
        if current is None:
            return
        key = _key_of(current)
        is_folder = key.startswith("f:")
        if is_folder:
            self.show_folder(key[2:])
        elif key[2:] != self.selected:
            self.show_entry(key[2:])

    def _tree_menu(self, pos):
        item = self.tree.itemAt(pos)
        if item is None:
            return
        self.tree.setCurrentItem(item)
        key = _key_of(item)
        menu = QMenu(self)
        if key.startswith("f:"):
            fid = key[2:]
            menu.addAction("Nueva entrada aquí", self.new_entry)
            menu.addAction("Nueva subcarpeta", lambda: self.new_folder(fid))
            menu.addSeparator()
            menu.addAction("Eliminar carpeta", lambda: self.delete_folder(fid))
            menu.exec(self.tree.viewport().mapToGlobal(pos))
            return

        entry_id = key[2:]
        entry = self._find(entry_id)
        if entry is None:
            return
        menu.addAction("Ver", lambda: self.show_entry(entry_id))
        menu.addAction("Editar", lambda: self.edit_entry(entry_id))
        menu.addSeparator()
        if entry.get("username"):
            menu.addAction("Copiar usuario",
                           lambda: self.win.copy_text(entry["username"], "Usuario copiado"))
        if entry.get("password"):
            menu.addAction("Copiar contraseña",
                           lambda: self.win.copy_text(entry["password"], "Contraseña copiada"))
        if entry.get("url"):
            menu.addAction("Copiar URL",
                           lambda: self.win.copy_text(entry["url"], "URL copiada"))
        menu.addSeparator()
        move = menu.addMenu("Mover a")
        move.addAction("Sin carpeta", lambda: self._move_entry(entry_id, ""))
        if self.vault.folders:
            move.addSeparator()
        for f in sorted(self.vault.folders, key=lambda f: self._folder_name(f["id"]).lower()):
            move.addAction(self._folder_name(f["id"]), lambda _=False, fid=f["id"]: self._move_entry(entry_id, fid))
        menu.addSeparator()
        menu.addAction("Eliminar", lambda: self.delete_entry(entry_id))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _move_entry(self, entry_id: str, folder_id: str):
        e = self._find(entry_id)
        if e is None or e.get("folder", "") == folder_id:
            self.refresh()  # también deshace el movimiento visual de un arrastre
            return
        e["folder"] = folder_id
        if not self._persist():
            self.refresh()
            return
        if self.selected == entry_id:
            self.show_entry(entry_id)  # el detalle muestra la carpeta nueva
        self.refresh()
        self.win.toast(f"Movida a «{self._folder_name(folder_id)}»" if folder_id
                       else "Sacada de la carpeta")

    # --- detalle
    def _swap_detail(self, new: QWidget):
        """Reemplaza el panel de detalle por uno nuevo. El anterior se borra
        después, para no destruir un widget que todavía está ejecutando un clic."""
        old = self.detail_scroll.takeWidget()
        self.detail_scroll.setWidget(new)
        if old is not None:
            old.hide()
            old.deleteLater()
        self.detail = new
        self.del_folder_btn.setEnabled(bool(self.selected or self.selected_folder))

    def _delete_selected(self):
        if self.selected_folder:
            self.delete_folder(self.selected_folder)
        elif self.selected:
            self.delete_entry(self.selected)

    def show_empty(self):
        self.selected = None
        self.selected_folder = None
        self._swap_detail(EntryDetail(self, None))

    def show_entry(self, entry_id):
        entry = self._find(entry_id)
        if entry is None:
            self.show_empty()
            return
        self.selected = entry_id
        self.selected_folder = None
        self._swap_detail(EntryDetail(self, entry))

    def show_folder(self, folder_id):
        folder = self._folder(folder_id)
        if folder is None:
            self.show_empty()
            return
        self.selected = None
        self.selected_folder = folder_id
        self._swap_detail(FolderDetail(self, folder))

    # --- atajos y ayuda
    def _focus_search(self):
        self.search.setFocus()
        self.search.selectAll()

    def _edit_selected(self):
        if self.selected:
            self.edit_entry(self.selected)

    def _show_shortcuts(self):
        QMessageBox.information(self, "Atajos de teclado", SHORTCUTS_TEXT)

    # --- carpetas
    def new_folder(self, parent_id: str = ""):
        dlg = QInputDialog(self)
        dlg.setObjectName("dialog")
        dlg.setWindowTitle("Nueva subcarpeta" if parent_id else "Nueva carpeta")
        dlg.setLabelText("Nombre de la carpeta:")
        dlg.setInputMode(QInputDialog.InputMode.TextInput)
        dlg.setTextValue("")
        if not dlg.exec():
            return
        name = " ".join(dlg.textValue().split())[:40]
        if not name:
            self.win.toast("El nombre no puede estar vacío")
            return
        if any(f["name"].lower() == name.lower() for f in self._subfolders(parent_id)):
            self.win.toast("Ya existe una carpeta con ese nombre")
            return
        fid = secrets.token_hex(8)
        self.vault.folders.append({"id": fid, "name": name, "parent": parent_id})
        if not self._persist():
            return
        self.selected = None
        self.selected_folder = fid
        self.refresh()
        self.show_folder(fid)
        self.win.toast("Carpeta creada")

    def delete_folder(self, folder_id: str | None = None):
        folder_id = folder_id or self.selected_folder
        folder = self._folder(folder_id) if folder_id else None
        if folder is None:
            self.win.toast("Selecciona una carpeta primero")
            return
        text = (f"¿Eliminar la carpeta «{folder['name']}»?\n\n"
                "Sus entradas y subcarpetas no se borran: suben un nivel.")
        if message(self, QMessageBox.Icon.Question, "Eliminar carpeta", text,
                   QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
            return
        parent = self._parent_of(folder)
        children = self._subfolders(folder_id)
        self.vault.folders = [f for f in self.vault.folders if f["id"] != folder_id]
        for child in children:  # sin nombres repetidos en el nivel de destino
            used = {f["name"].lower() for f in self._subfolders(parent) if f is not child}
            name, n = child["name"], 2
            while name.lower() in used:
                name, n = f"{child['name']} ({n})", n + 1
            child["name"], child["parent"] = name, parent
        for e in self.vault.entries:
            if e.get("folder") == folder_id:
                e["folder"] = parent
        if not self._persist():
            self.refresh()
            return
        self.show_empty()
        self.refresh()
        self.win.toast("Carpeta eliminada")

    # --- acciones sobre entradas
    def _persist(self) -> bool:
        try:
            self.vault.save()
            return True
        except OSError as ex:
            self.vault.restore()
            message(self, QMessageBox.Icon.Critical, "Error",
                    f"No se pudo guardar. El cambio se descartó.\n{ex}")
            return False

    def new_entry(self):
        self._open_editor(None)

    def edit_entry(self, entry_id):
        entry = self._find(entry_id)
        if entry:
            self._open_editor(entry)

    def _open_editor(self, entry):
        dlg = EntryDialog(self, entry)
        if not dlg.exec():
            return
        data = dlg.result_data
        data["folder"] = entry.get("folder", "") if entry else self._default_folder()
        for i, e in enumerate(self.vault.entries):
            if e["id"] == data["id"]:
                self.vault.entries[i] = data
                break
        else:
            self.vault.entries.append(data)
        if not self._persist():
            self.refresh()
            return
        self.selected = data["id"]
        self.selected_folder = None
        self.refresh()
        self.show_entry(data["id"])
        self.win.toast("Entrada guardada")

    def delete_entry(self, entry_id):
        entry = self._find(entry_id)
        if not entry:
            return
        answer = message(self, QMessageBox.Icon.Question, "Eliminar", f"¿Eliminar «{entry['title']}»?",
                         QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.vault.entries = [e for e in self.vault.entries if e["id"] != entry_id]
        if not self._persist():
            self.refresh()
            return
        self.show_empty()
        self.refresh()
        self.win.toast("Entrada eliminada")


# ----------------------------------------------------------------- ventana principal
def backup_error_text(ex: Exception) -> str:
    """Mensaje comprensible, sin volcar detalles que puedan incluir credenciales."""
    name = type(ex).__name__
    if name == "BackupError":
        return str(ex)
    if name == "AccessDeniedError":
        return "Autorización cancelada o cuenta sin permiso. No se creó la copia."
    if name in ("ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout",
                "SSLError", "TransportError"):
        return "No hay conexión con Google. Revisa tu internet e inténtalo de nuevo."
    if name in ("WSGITimeoutError", "AttributeError"):
        return "No se recibió la autorización a tiempo. Inténtalo de nuevo."
    status = getattr(getattr(ex, "response", None), "status_code", None)
    if status:
        return f"Google Drive rechazó la copia (error {status})."
    return f"No se pudo crear la copia ({name})."


class ShadowWindow(QMainWindow):
    backup_done = Signal(bool, str)  # (correcto, mensaje), emitida desde otro hilo

    def __init__(self):
        super().__init__()
        self._backup_running = False
        self.backup_done.connect(self._on_backup_done)
        self.setObjectName("main")
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(QIcon(make_logo(64)))
        self.resize(1120, 720)
        self.setMinimumSize(560, 460)

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        self.toast_label = QLabel(self)
        self.toast_label.setObjectName("toast")
        self.toast_label.setTextFormat(Qt.TextFormat.PlainText)
        self.toast_label.setWordWrap(True)
        self.toast_label.hide()
        self.toast_effect = QGraphicsOpacityEffect(self.toast_label)
        self.toast_label.setGraphicsEffect(self.toast_effect)
        self.toast_timer = QTimer(self)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(self._toast_out)

        self._copied: str | None = None
        self.clip_timer = QTimer(self)
        self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(self._clear_clipboard)
        QApplication.instance().aboutToQuit.connect(self._clear_clipboard)

        self._last_activity = time.time()
        self.idle_timer = QTimer(self)  # reloj real: también cuenta la suspensión
        self.idle_timer.timeout.connect(self._check_idle)
        QApplication.instance().installEventFilter(self)

        self.show_auth()

    def _set_page(self, page: QWidget):
        old = self.stack.currentWidget()
        self.stack.addWidget(page)
        self.stack.setCurrentWidget(page)
        if old is not None:
            self.stack.removeWidget(old)
            old.deleteLater()
            self._veil_out()

    def _veil_out(self):
        veil = QWidget(self)
        veil.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        veil.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        veil.setStyleSheet("background: #061233;")
        veil.setGeometry(self.rect())
        effect = QGraphicsOpacityEffect(veil)
        veil.setGraphicsEffect(effect)
        veil.show()
        anim = QPropertyAnimation(effect, b"opacity", veil)
        anim.setDuration(160)
        anim.setStartValue(1.0)
        anim.setEndValue(0.0)
        anim.finished.connect(veil.deleteLater)
        anim.start()

    def eventFilter(self, obj, event):
        if event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                            QEvent.Type.MouseMove, QEvent.Type.Wheel):
            self._check_idle()  # antes de reiniciar: el plazo pudo vencer en suspensión
            self._last_activity = time.time()
        return super().eventFilter(obj, event)

    def _check_idle(self):
        if self.idle_timer.isActive() and time.time() - self._last_activity >= IDLE_LIMIT:
            self.idle_timer.stop()
            for w in QApplication.topLevelWidgets():  # diálogos y menús abiertos
                if w.isVisible() and isinstance(w, QDialog):
                    w.done(0)
                elif w.isVisible() and isinstance(w, QMenu):
                    w.close()
            QTimer.singleShot(0, self.lock)

    def closeEvent(self, event):
        self._clear_clipboard()
        super().closeEvent(event)

    def show_auth(self):
        page = AuthPage()
        page.unlocked.connect(self.open_vault)
        self._set_page(page)

    def open_vault(self, vault: Vault):
        self._set_page(VaultPage(vault, self))
        self._last_activity = time.time()
        self.idle_timer.start(5000)

    def lock(self):
        self.idle_timer.stop()
        self._clear_clipboard()
        self.show_auth()

    # --- copia de seguridad en Google Drive
    def start_backup(self, path: Path):
        if self._backup_running:
            self.toast("Ya hay una copia en curso")
            return
        self._backup_running = True
        self.toast("Autoriza la copia en tu navegador…")
        threading.Thread(target=self._run_backup, args=(path,), daemon=True).start()

    def _run_backup(self, path: Path):
        """Corre fuera del hilo de la interfaz: solo se comunica mediante la señal."""
        try:
            import cloud  # carga diferida: no afecta al arranque
            self.backup_done.emit(True, cloud.backup(path))
        except Exception as ex:  # cualquier fallo debe avisarse y liberar el botón
            self.backup_done.emit(False, backup_error_text(ex))

    def _on_backup_done(self, ok: bool, text: str):
        self._backup_running = False
        icon = QMessageBox.Icon.Information if ok else QMessageBox.Icon.Warning
        message(self, icon, "Copia de seguridad", text)

    def _stop_toast_anims(self):
        for name in ("_move_anim", "_fade"):
            anim = getattr(self, name, None)
            if anim is not None:
                anim.stop()

    def toast(self, text: str):
        self._stop_toast_anims()
        self.toast_label.setText(text)
        self.toast_label.setMaximumWidth(max(240, self.width() - 60))
        self.toast_label.adjustSize()
        x = max(10, (self.width() - self.toast_label.width()) // 2)
        y = self.height() - self.toast_label.height() - 28
        self.toast_label.move(x, y + 16)
        self.toast_label.raise_()
        self.toast_label.show()
        self.toast_effect.setOpacity(0.0)

        self._move_anim = QPropertyAnimation(self.toast_label, b"pos", self)
        self._move_anim.setDuration(300)
        self._move_anim.setStartValue(QPoint(x, y + 16))
        self._move_anim.setEndValue(QPoint(x, y))
        self._move_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._move_anim.start()

        self._fade = QPropertyAnimation(self.toast_effect, b"opacity", self)
        self._fade.setDuration(300)
        self._fade.setStartValue(0.0)
        self._fade.setEndValue(1.0)
        self._fade.start()
        self.toast_timer.start(2200)

    def _toast_out(self):
        self._stop_toast_anims()
        self._fade = QPropertyAnimation(self.toast_effect, b"opacity", self)
        self._fade.setDuration(250)
        self._fade.setStartValue(1.0)
        self._fade.setEndValue(0.0)
        self._fade.finished.connect(self.toast_label.hide)
        self._fade.start()

    def copy_text(self, text: str, msg: str = "Copiado"):
        data = QMimeData()
        data.setText(text)
        if sys.platform == "win32":
            data.setData(WIN_NO_HISTORY, b"1")
        QApplication.clipboard().setMimeData(data)
        self._copied = text
        self.toast(wrap_text(msg) + " · se borrará en 20 s")
        self.clip_timer.start(20000)

    def _clear_clipboard(self):
        """Borra el portapapeles solo si aún contiene lo copiado por Shadow."""
        if self._copied is None:
            return
        cb = QApplication.clipboard()
        if cb.text().replace("\r\n", "\n") == self._copied.replace("\r\n", "\n"):
            cb.clear()
        self._copied = None


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont(pick_font_family(), 10))
    app.setStyleSheet(STYLE)
    window = ShadowWindow()
    window.show()
    sys.exit(app.exec())
