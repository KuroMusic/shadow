#!/usr/bin/env python3
"""Shadow - gestor de datos y contraseñas cifrados. Interfaz con PySide6 (Qt)."""
import base64
import json
import os
import re
import secrets
import string
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from PySide6.QtCore import QEasingCurve, QPoint, QPropertyAnimation, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFrame, QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMainWindow, QMessageBox, QProgressBar, QPushButton,
    QStackedWidget, QTextEdit, QVBoxLayout, QWidget,
)

APP_NAME = "Shadow"
VAULT_DIR = Path.home() / ".shadow"
VERIFY_TEXT = b"shadow-ok"
SYMBOLS = "!@#$%^&*-_=+"
DOT = "•" * 12

STRENGTH_INFO = {
    0: ("Muy débil", "#ff4d6d"),
    1: ("Muy débil", "#ff4d6d"),
    2: ("Débil", "#ff9f43"),
    3: ("Media", "#feca57"),
    4: ("Buena", "#54a0ff"),
    5: ("Fuerte", "#1dd1a1"),
}

STYLE = """
* { font-family: "Segoe UI", "Inter", "Ubuntu", "Helvetica", sans-serif; font-size: 14px; color: #e8ebf5; }
QMainWindow#main, QDialog#dialog {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0c1020, stop:0.6 #151a2e, stop:1 #1b1433);
}
QWidget { background: transparent; }
QFrame#card { background: rgba(255,255,255,0.045); border: 1px solid rgba(255,255,255,0.09); border-radius: 18px; }
QFrame#field { background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.06); border-radius: 12px; }
QLabel#title { font-size: 34px; font-weight: 800; color: #ffffff; }
QLabel#h1 { font-size: 24px; font-weight: 700; color: #ffffff; }
QLabel#h2 { font-size: 18px; font-weight: 700; color: #ffffff; }
QLabel#brand { font-size: 17px; font-weight: 700; color: #ffffff; }
QLabel#subtitle { color: #8c95b3; }
QLabel#caption { color: #7c86a6; font-size: 11px; font-weight: 700; }
QLabel#value { font-size: 15px; color: #f2f4fb; }
QLabel#notes { color: #cfd5e8; }
QLabel#error { color: #ff6b81; }
QLabel#toast {
    background: #1d2340; border: 1px solid #7c5cff; border-radius: 12px;
    padding: 10px 18px; color: #ffffff; font-weight: 600;
}
QLineEdit, QComboBox, QTextEdit {
    background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.10);
    border-radius: 10px; padding: 10px 14px; selection-background-color: #7c5cff;
}
QLineEdit:focus, QComboBox:focus, QTextEdit:focus {
    border: 1px solid #7c5cff; background: rgba(124,92,255,0.10);
}
QComboBox::drop-down { border: none; width: 26px; }
QComboBox QAbstractItemView {
    background: #161b30; border: 1px solid #2a3150;
    selection-background-color: #7c5cff; outline: 0; padding: 4px;
}
QPushButton { border-radius: 10px; padding: 10px 16px; font-weight: 600; }
QPushButton#primary {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #7c5cff, stop:1 #3ea6ff);
    color: #ffffff; border: none;
}
QPushButton#primary:hover {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #8f75ff, stop:1 #5bb6ff);
}
QPushButton#primary:pressed { padding-top: 11px; padding-bottom: 9px; }
QPushButton#ghost { background: rgba(255,255,255,0.07); border: 1px solid rgba(255,255,255,0.08); }
QPushButton#ghost:hover { background: rgba(255,255,255,0.13); }
QPushButton#danger { background: rgba(255,77,109,0.15); color: #ff8fa3; border: 1px solid rgba(255,77,109,0.35); }
QPushButton#danger:hover { background: #ff4d6d; color: #ffffff; }
QPushButton#tab { background: transparent; color: #8c95b3; border: 1px solid transparent; }
QPushButton#tab:hover { color: #ffffff; }
QPushButton#tab:checked { background: rgba(124,92,255,0.22); color: #ffffff; border: 1px solid rgba(124,92,255,0.5); }
QListWidget { background: transparent; border: none; outline: 0; }
QListWidget::item { background: rgba(255,255,255,0.035); border-radius: 12px; padding: 10px 14px; margin: 3px 2px; }
QListWidget::item:hover { background: rgba(255,255,255,0.08); }
QListWidget::item:selected { background: rgba(124,92,255,0.28); color: #ffffff; }
QProgressBar { background: rgba(255,255,255,0.08); border: none; border-radius: 3px; }
QProgressBar::chunk { background: #7c5cff; border-radius: 3px; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 4px; }
QScrollBar::handle:vertical { background: rgba(255,255,255,0.18); border-radius: 4px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
QMessageBox { background: #161b30; }
"""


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


class Vault:
    """Un perfil = un archivo .shadow cifrado con la contraseña maestra."""

    def __init__(self, path: Path):
        self.path = path
        self.name = path.stem
        self.entries: list[dict] = []
        self.salt: bytes | None = None
        self.token: str | None = None
        self.fernet: Fernet | None = None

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
        self.save()

    def unlock(self, password: str) -> bool:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        salt = base64.b64decode(data["salt"])
        fernet = Fernet(derive_key(password, salt))
        try:
            if fernet.decrypt(data["token"].encode()) != VERIFY_TEXT:
                return False
            self.entries = json.loads(fernet.decrypt(data["data"].encode()))
        except InvalidToken:
            return False
        self.salt, self.token, self.fernet = salt, data["token"], fernet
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
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, self.path)  # escritura atómica


# ----------------------------------------------------------------- utilidades UI
def fade_in(widget, duration=260):
    effect = widget.graphicsEffect()
    if not isinstance(effect, QGraphicsOpacityEffect):
        effect = QGraphicsOpacityEffect(widget)
        widget.setGraphicsEffect(effect)
    anim = QPropertyAnimation(effect, b"opacity", effect)
    anim.setDuration(duration)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    anim.start()
    return anim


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
    label.setStyleSheet(f"color: {color}; font-weight: 600;")
    meter.setStyleSheet(
        "QProgressBar { background: rgba(255,255,255,0.08); border: none; border-radius: 3px; }"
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
        self.setMinimumWidth(480)
        self.entry = entry or {}
        self.result_data: dict | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(26, 24, 26, 22)
        root.setSpacing(8)

        head = QLabel("Editar entrada" if entry else "Nueva entrada")
        head.setObjectName("h2")
        root.addWidget(head)

        self.title_in = self._line("Título", self.entry.get("title", ""), root)
        self.user_in = self._line("Usuario", self.entry.get("username", ""), root)

        root.addWidget(self._caption("Contraseña"))
        row = QHBoxLayout()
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

        self.url_in = self._line("URL", self.entry.get("url", ""), root)

        root.addWidget(self._caption("Notas"))
        self.notes_in = QTextEdit()
        self.notes_in.setPlainText(self.entry.get("notes", ""))
        self.notes_in.setFixedHeight(90)
        root.addWidget(self.notes_in)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancelar")
        cancel.setObjectName("ghost")
        cancel.clicked.connect(self.reject)
        save = QPushButton("Guardar")
        save.setObjectName("primary")
        save.clicked.connect(self._save)
        buttons.addWidget(cancel)
        buttons.addWidget(save)
        root.addLayout(buttons)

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
        return lbl

    def _line(self, label, value, layout):
        layout.addWidget(self._caption(label))
        line = QLineEdit(value)
        layout.addWidget(line)
        return line

    def _toggle_reveal(self, on: bool):
        self.pw_in.setEchoMode(QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password)
        self.reveal_btn.setText("Ocultar" if on else "Ver")

    def _save(self):
        title = self.title_in.text().strip()
        if not title:
            QMessageBox.warning(self, "Falta dato", "El título es obligatorio.")
            return
        self.result_data = {
            "id": self.entry.get("id") or secrets.token_hex(8),
            "title": title,
            "username": self.user_in.text().strip(),
            "password": self.pw_in.text(),
            "url": self.url_in.text().strip(),
            "notes": self.notes_in.toPlainText().strip(),
        }
        self.accept()


# ----------------------------------------------------------------- pantalla de acceso
class AuthPage(QWidget):
    unlocked = Signal(object)

    def __init__(self):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        card = QFrame()
        card.setObjectName("card")
        card.setFixedWidth(430)
        shadow = QGraphicsDropShadowEffect(card)
        shadow.setBlurRadius(70)
        shadow.setOffset(0, 14)
        shadow.setColor(QColor(0, 0, 0, 170))
        card.setGraphicsEffect(shadow)
        outer.addWidget(card)

        lay = QVBoxLayout(card)
        lay.setContentsMargins(36, 36, 36, 32)
        lay.setSpacing(12)

        logo = QLabel("SHADOW")
        logo.setObjectName("title")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub = QLabel("Tus datos, cifrados y solo tuyos")
        sub.setObjectName("subtitle")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(logo)
        lay.addWidget(sub)
        lay.addSpacing(8)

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

        self.error = QLabel("")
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
        self.form.addWidget(self.profile)
        self.form.addWidget(self.pw)
        self.form.addWidget(btn)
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
            vault.create(pw1)
            self.unlocked.emit(vault)
            return
        self.error.setText(msg)
        fade_in(self.error, 200)


# ----------------------------------------------------------------- pantalla principal
class VaultPage(QWidget):
    def __init__(self, vault: Vault, window: "ShadowWindow"):
        super().__init__()
        self.vault = vault
        self.win = window
        self.selected: str | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(16)

        top = QFrame()
        top.setObjectName("card")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(18, 12, 18, 12)
        tl.setSpacing(10)
        brand = QLabel(f"🔐  {vault.name}")
        brand.setObjectName("brand")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Buscar por título, usuario o URL…")
        self.search.textChanged.connect(self.refresh)
        add = QPushButton("+  Nueva")
        add.setObjectName("primary")
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.clicked.connect(self.new_entry)
        lock = QPushButton("Bloquear")
        lock.setObjectName("ghost")
        lock.setCursor(Qt.CursorShape.PointingHandCursor)
        lock.clicked.connect(self.win.lock)
        tl.addWidget(brand)
        tl.addStretch(1)
        tl.addWidget(self.search, 2)
        tl.addWidget(add)
        tl.addWidget(lock)
        root.addWidget(top)

        body = QHBoxLayout()
        body.setSpacing(16)

        left = QFrame()
        left.setObjectName("card")
        left.setFixedWidth(340)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(12, 12, 12, 12)
        self.list = QListWidget()
        self.list.currentItemChanged.connect(self._on_select)
        ll.addWidget(self.list)

        right = QFrame()
        right.setObjectName("card")
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self.detail = QWidget()
        self.detail_layout = QVBoxLayout(self.detail)
        self.detail_layout.setContentsMargins(28, 24, 28, 24)
        self.detail_layout.setSpacing(12)
        rl.addWidget(self.detail)

        body.addWidget(left)
        body.addWidget(right, 1)
        root.addLayout(body, 1)

        self.refresh()
        self.show_empty()
        fade_in(self)

    # --- lista
    def _find(self, entry_id):
        return next((e for e in self.vault.entries if e["id"] == entry_id), None)

    def refresh(self):
        q = self.search.text().strip().lower()
        self.list.blockSignals(True)
        self.list.clear()
        items = sorted(
            (e for e in self.vault.entries
             if q in f"{e['title']} {e.get('username', '')} {e.get('url', '')}".lower()),
            key=lambda e: e["title"].lower(),
        )
        for e in items:
            it = QListWidgetItem(f"{e['title']}\n{e.get('username', '') or '—'}")
            it.setData(Qt.ItemDataRole.UserRole, e["id"])
            it.setSizeHint(QSize(0, 62))
            self.list.addItem(it)
            if e["id"] == self.selected:
                self.list.setCurrentItem(it)
        self.list.blockSignals(False)

    def _on_select(self, current, _previous):
        if current is not None:
            self.show_entry(current.data(Qt.ItemDataRole.UserRole))

    # --- detalle
    def show_empty(self):
        self.selected = None
        clear_layout(self.detail_layout)
        lbl = QLabel("Selecciona una entrada\no crea una nueva")
        lbl.setObjectName("subtitle")
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.detail_layout.addStretch(1)
        self.detail_layout.addWidget(lbl)
        self.detail_layout.addStretch(1)

    def show_entry(self, entry_id):
        entry = self._find(entry_id)
        if entry is None:
            self.show_empty()
            return
        self.selected = entry_id
        clear_layout(self.detail_layout)
        self._build_detail(entry)
        fade_in(self.detail)

    def _build_detail(self, entry):
        title = QLabel(entry["title"])
        title.setObjectName("h1")
        self.detail_layout.addWidget(title)
        self.detail_layout.addSpacing(8)

        self._row("Usuario", entry.get("username", ""), copy=True)
        self._password_row(entry.get("password", ""))
        self._row("Sitio web", entry.get("url", ""), copy=True)

        cap = QLabel("NOTAS")
        cap.setObjectName("caption")
        self.detail_layout.addWidget(cap)
        notes = QLabel(entry.get("notes") or "—")
        notes.setObjectName("notes")
        notes.setWordWrap(True)
        notes.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.detail_layout.addWidget(notes)
        self.detail_layout.addStretch(1)

        bar = QHBoxLayout()
        edit = QPushButton("Editar")
        edit.setObjectName("ghost")
        edit.setCursor(Qt.CursorShape.PointingHandCursor)
        edit.clicked.connect(lambda: self.edit_entry(entry["id"]))
        delete = QPushButton("Eliminar")
        delete.setObjectName("danger")
        delete.setCursor(Qt.CursorShape.PointingHandCursor)
        delete.clicked.connect(lambda: self.delete_entry(entry["id"]))
        bar.addWidget(edit)
        bar.addStretch(1)
        bar.addWidget(delete)
        self.detail_layout.addLayout(bar)

    def _field_box(self):
        box = QFrame()
        box.setObjectName("field")
        h = QHBoxLayout(box)
        h.setContentsMargins(16, 10, 12, 10)
        h.setSpacing(10)
        col = QVBoxLayout()
        col.setSpacing(2)
        self.detail_layout.addWidget(box)
        return box, h, col

    def _row(self, label, value, copy=False):
        box, h, col = self._field_box()
        cap = QLabel(label.upper())
        cap.setObjectName("caption")
        val = QLabel(value or "—")
        val.setObjectName("value")
        val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        col.addWidget(cap)
        col.addWidget(val)
        h.addLayout(col, 1)
        if copy and value:
            btn = QPushButton("Copiar")
            btn.setObjectName("ghost")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, v=value: self.win.copy_text(v, "Copiado"))
            h.addWidget(btn)

    def _password_row(self, pw):
        box, h, col = self._field_box()
        cap = QLabel("CONTRASEÑA")
        cap.setObjectName("caption")
        val = QLabel(DOT if pw else "—")
        val.setObjectName("value")
        col.addWidget(cap)
        col.addWidget(val)
        h.addLayout(col, 1)

        reveal = QPushButton("Ver")
        reveal.setObjectName("ghost")
        reveal.setCheckable(True)
        reveal.setCursor(Qt.CursorShape.PointingHandCursor)

        def toggle(on: bool):
            if pw:
                val.setText(pw if on else DOT)
            reveal.setText("Ocultar" if on else "Ver")

        reveal.toggled.connect(toggle)
        h.addWidget(reveal)
        if pw:
            copy = QPushButton("Copiar")
            copy.setObjectName("ghost")
            copy.setCursor(Qt.CursorShape.PointingHandCursor)
            copy.clicked.connect(lambda _=False, v=pw: self.win.copy_text(v, "Contraseña copiada"))
            h.addWidget(copy)

    # --- acciones
    def _persist(self):
        try:
            self.vault.save()
        except OSError as ex:
            QMessageBox.critical(self, "Error", f"No se pudo guardar:\n{ex}")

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
        for i, e in enumerate(self.vault.entries):
            if e["id"] == data["id"]:
                self.vault.entries[i] = data
                break
        else:
            self.vault.entries.append(data)
        self._persist()
        self.selected = data["id"]
        self.refresh()
        self.show_entry(data["id"])
        self.win.toast("Entrada guardada")

    def delete_entry(self, entry_id):
        entry = self._find(entry_id)
        if not entry:
            return
        answer = QMessageBox.question(self, "Eliminar", f"¿Eliminar «{entry['title']}»?")
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.vault.entries = [e for e in self.vault.entries if e["id"] != entry_id]
        self._persist()
        self.selected = None
        self.refresh()
        self.show_empty()
        self.win.toast("Entrada eliminada")


# ----------------------------------------------------------------- ventana principal
class ShadowWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setObjectName("main")
        self.setWindowTitle(APP_NAME)
        self.resize(1120, 720)
        self.setMinimumSize(900, 600)

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        self.toast_label = QLabel(self)
        self.toast_label.setObjectName("toast")
        self.toast_label.hide()
        self.toast_effect = QGraphicsOpacityEffect(self.toast_label)
        self.toast_label.setGraphicsEffect(self.toast_effect)
        self.toast_timer = QTimer(self)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(self._toast_out)

        self.show_auth()

    def _set_page(self, page: QWidget):
        old = self.stack.currentWidget()
        self.stack.addWidget(page)
        self.stack.setCurrentWidget(page)
        fade_in(page)
        if old is not None:
            self.stack.removeWidget(old)
            old.deleteLater()

    def show_auth(self):
        page = AuthPage()
        page.unlocked.connect(self.open_vault)
        self._set_page(page)

    def open_vault(self, vault: Vault):
        self._set_page(VaultPage(vault, self))

    def lock(self):
        self.show_auth()

    def toast(self, text: str):
        self.toast_label.setText(text)
        self.toast_label.adjustSize()
        x = (self.width() - self.toast_label.width()) // 2
        y = self.height() - self.toast_label.height() - 28
        self.toast_label.move(x, y + 16)
        self.toast_label.raise_()
        self.toast_label.show()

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
        self._fade = QPropertyAnimation(self.toast_effect, b"opacity", self)
        self._fade.setDuration(250)
        self._fade.setStartValue(1.0)
        self._fade.setEndValue(0.0)
        self._fade.finished.connect(self.toast_label.hide)
        self._fade.start()

    def copy_text(self, text: str, msg: str = "Copiado"):
        QApplication.clipboard().setText(text)
        self.toast(f"{msg} · se borrará en 20 s")
        QTimer.singleShot(20000, lambda: self._clear_clipboard(text))

    def _clear_clipboard(self, text: str):
        cb = QApplication.clipboard()
        if cb.text() == text:
            cb.clear()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = ShadowWindow()
    window.show()
    sys.exit(app.exec())
