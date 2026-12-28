#!/usr/bin/env python3
"""Shadow - gestor de datos y contraseñas cifrados (Windows y Linux)."""
import base64
import json
import os
import re
import secrets
import string
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

APP_NAME = "Shadow"
VAULT_DIR = Path.home() / ".shadow"
VERIFY_TEXT = b"shadow-ok"
SYMBOLS = "!@#$%^&*-_=+"
DOT = "•" * 12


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


class EntryDialog(ctk.CTkToplevel):
    FIELDS = [("title", "Título"), ("username", "Usuario"),
              ("password", "Contraseña"), ("url", "URL")]

    def __init__(self, parent, entry: dict | None, on_save):
        super().__init__(parent)
        self.geometry("460x560")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.entry = entry or {}
        self.on_save = on_save
        self.widgets: dict[str, ctk.CTkEntry] = {}

        ctk.CTkLabel(self, text="Editar entrada" if entry else "Nueva entrada",
                     font=ctk.CTkFont(size=18, weight="bold")).pack(anchor="w", padx=24, pady=(20, 10))

        for key, label in self.FIELDS:
            ctk.CTkLabel(self, text=label, anchor="w").pack(fill="x", padx=24, pady=(8, 0))
            if key == "password":
                row = ctk.CTkFrame(self, fg_color="transparent")
                row.pack(fill="x", padx=24)
                ent = ctk.CTkEntry(row, show="•")
                ent.pack(side="left", fill="x", expand=True)
                self.pw_btn = ctk.CTkButton(row, text="Ver", width=60, command=self._toggle_pw)
                self.pw_btn.pack(side="right", padx=(6, 0))
                ctk.CTkButton(row, text="Generar", width=80, command=self._gen).pack(side="right", padx=(6, 0))
                self.pw_entry = ent
            else:
                ent = ctk.CTkEntry(self)
                ent.pack(fill="x", padx=24)
            ent.insert(0, self.entry.get(key, ""))
            self.widgets[key] = ent

        ctk.CTkLabel(self, text="Notas", anchor="w").pack(fill="x", padx=24, pady=(8, 0))
        self.notes = ctk.CTkTextbox(self, height=80)
        self.notes.pack(fill="x", padx=24)
        self.notes.insert("1.0", self.entry.get("notes", ""))

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=24, pady=20)
        ctk.CTkButton(bar, text="Guardar", command=self._save).pack(side="right")
        ctk.CTkButton(bar, text="Cancelar", fg_color="gray30", command=self.destroy).pack(side="right", padx=8)

    def _toggle_pw(self):
        hidden = self.pw_entry.cget("show") == "•"
        self.pw_entry.configure(show="" if hidden else "•")
        self.pw_btn.configure(text="Ocultar" if hidden else "Ver")

    def _gen(self):
        self.pw_entry.delete(0, "end")
        self.pw_entry.insert(0, generate_password())

    def _save(self):
        data = {k: w.get().strip() for k, w in self.widgets.items() if k != "password"}
        data["password"] = self.pw_entry.get()  # las contraseñas no se recortan
        if not data["title"]:
            messagebox.showwarning("Falta dato", "El título es obligatorio.", parent=self)
            return
        data["notes"] = self.notes.get("1.0", "end").strip()
        data["id"] = self.entry.get("id") or secrets.token_hex(8)
        self.on_save(data)
        self.destroy()


class MainFrame(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.vault = app.vault
        self.selected: str | None = None
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(self, corner_radius=12)
        top.grid(row=0, column=0, columnspan=2, sticky="ew", padx=16, pady=(16, 8))
        ctk.CTkLabel(top, text=f"🔐 {self.vault.name}",
                     font=ctk.CTkFont(size=18, weight="bold")).pack(side="left", padx=12, pady=10)
        ctk.CTkButton(top, text="Bloquear", width=90, fg_color="gray30",
                      command=app.show_login).pack(side="right", padx=12)
        ctk.CTkButton(top, text="+ Nueva", width=90, command=self.new_entry).pack(side="right", padx=4)

        left = ctk.CTkFrame(self, corner_radius=12, width=320)
        left.grid(row=1, column=0, sticky="nsew", padx=(16, 8), pady=(0, 16))
        self.search = ctk.CTkEntry(left, placeholder_text="Buscar...")
        self.search.pack(fill="x", padx=10, pady=10)
        self.search.bind("<KeyRelease>", lambda e: self.refresh_list())
        self.list_frame = ctk.CTkScrollableFrame(left, corner_radius=8)
        self.list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.detail = ctk.CTkFrame(self, corner_radius=12)
        self.detail.grid(row=1, column=1, sticky="nsew", padx=(8, 16), pady=(0, 16))

        self.refresh_list()
        self.show_detail(None)

    def persist(self):
        try:
            self.vault.save()
        except OSError as ex:
            messagebox.showerror("Error", f"No se pudo guardar:\n{ex}", parent=self)

    def refresh_list(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        q = self.search.get().strip().lower()
        matches = [e for e in self.vault.entries
                   if q in (e["title"] + e.get("username", "") + e.get("url", "")).lower()]
        if not matches:
            ctk.CTkLabel(self.list_frame, text="Sin entradas", text_color="gray").pack(pady=20)
        for e in sorted(matches, key=lambda x: x["title"].lower()):
            active = e["id"] == self.selected
            ctk.CTkButton(
                self.list_frame, text=f"{e['title']}\n{e.get('username', '')}", anchor="w", height=52,
                fg_color="#1f6aa5" if active else ("gray75", "gray25"),
                command=lambda i=e["id"]: self.show_detail(i),
            ).pack(fill="x", pady=3, padx=4)

    def show_detail(self, entry_id):
        self.selected = entry_id
        for w in self.detail.winfo_children():
            w.destroy()
        entry = next((e for e in self.vault.entries if e["id"] == entry_id), None)
        self.refresh_list()
        if not entry:
            ctk.CTkLabel(self.detail, text="Selecciona una entrada o crea una nueva",
                         text_color="gray").pack(expand=True)
            return

        ctk.CTkLabel(self.detail, text=entry["title"],
                     font=ctk.CTkFont(size=22, weight="bold")).pack(anchor="w", padx=20, pady=(20, 10))
        self._field("Usuario", entry.get("username", ""))
        self._password_field(entry.get("password", ""))
        self._field("URL", entry.get("url", ""))

        ctk.CTkLabel(self.detail, text="Notas", anchor="w", text_color="gray").pack(fill="x", padx=20, pady=(10, 0))
        notes = ctk.CTkTextbox(self.detail, height=100)
        notes.insert("1.0", entry.get("notes", ""))
        notes.configure(state="disabled")
        notes.pack(fill="x", padx=20)

        bar = ctk.CTkFrame(self.detail, fg_color="transparent")
        bar.pack(side="bottom", fill="x", padx=20, pady=20)
        ctk.CTkButton(bar, text="Editar", command=lambda: self.edit_entry(entry)).pack(side="left")
        ctk.CTkButton(bar, text="Eliminar", fg_color="#b03a3a", hover_color="#8a2c2c",
                      command=lambda: self.delete_entry(entry)).pack(side="right")

    def _field(self, label, value):
        row = ctk.CTkFrame(self.detail, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=6)
        ctk.CTkLabel(row, text=label, width=90, anchor="w", text_color="gray").pack(side="left")
        ctk.CTkLabel(row, text=value or "—", anchor="w").pack(side="left", fill="x", expand=True)
        if value:
            ctk.CTkButton(row, text="Copiar", width=80,
                          command=lambda: self.app.copy(value)).pack(side="right")

    def _password_field(self, pw):
        row = ctk.CTkFrame(self.detail, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=6)
        ctk.CTkLabel(row, text="Contraseña", width=90, anchor="w", text_color="gray").pack(side="left")
        lbl = ctk.CTkLabel(row, text=DOT if pw else "—", anchor="w")
        lbl.pack(side="left", fill="x", expand=True)
        state = {"shown": False}

        def toggle():
            state["shown"] = not state["shown"]
            lbl.configure(text=(pw if state["shown"] else DOT) if pw else "—")
            btn.configure(text="Ocultar" if state["shown"] else "Ver")

        btn = ctk.CTkButton(row, text="Ver", width=70, command=toggle)
        btn.pack(side="right", padx=4)
        if pw:
            ctk.CTkButton(row, text="Copiar", width=80,
                          command=lambda: self.app.copy(pw)).pack(side="right")

    def _upsert(self, data):
        for i, e in enumerate(self.vault.entries):
            if e["id"] == data["id"]:
                self.vault.entries[i] = data
                break
        else:
            self.vault.entries.append(data)
        self.persist()
        self.show_detail(data["id"])

    def new_entry(self):
        EntryDialog(self, None, self._upsert)

    def edit_entry(self, entry):
        EntryDialog(self, entry, self._upsert)

    def delete_entry(self, entry):
        if messagebox.askyesno("Eliminar", f"¿Eliminar «{entry['title']}»?", parent=self):
            self.vault.entries = [e for e in self.vault.entries if e["id"] != entry["id"]]
            self.persist()
            self.show_detail(None)


class AuthFrame(ctk.CTkFrame):
    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        card = ctk.CTkFrame(self, corner_radius=16, width=420)
        card.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(card, text="SHADOW", font=ctk.CTkFont(size=32, weight="bold")).pack(pady=(30, 4), padx=40)
        ctk.CTkLabel(card, text="Tus datos, cifrados y solo tuyos", text_color="gray").pack(pady=(0, 20))

        has_profiles = bool(Vault.list_profiles())
        self.tabs = ctk.CTkSegmentedButton(card, values=["Ingresar", "Crear perfil"], command=self._switch)
        self.tabs.set("Ingresar" if has_profiles else "Crear perfil")
        self.tabs.pack(padx=30, fill="x")

        self.body = ctk.CTkFrame(card, fg_color="transparent")
        self.body.pack(fill="both", padx=30, pady=20)
        self._switch(self.tabs.get())

    def _clear_body(self):
        for w in self.body.winfo_children():
            w.destroy()

    def _switch(self, value):
        self._clear_body()
        self.msg = ctk.CTkLabel(self, text="", text_color="#e05555")
        if value == "Ingresar":
            self._build_login()
        else:
            self._build_create()

    def _build_login(self):
        profiles = Vault.list_profiles()
        if not profiles:
            ctk.CTkLabel(self.body, text="Aún no hay perfiles. Crea uno primero.",
                         text_color="gray").pack(pady=20)
            return
        self.profile = ctk.CTkOptionMenu(self.body, values=profiles)
        self.profile.pack(fill="x", pady=6)
        self.pw = ctk.CTkEntry(self.body, placeholder_text="Contraseña maestra", show="•", height=40)
        self.pw.pack(fill="x", pady=6)
        self.pw.bind("<Return>", lambda e: self._login())
        self.pw.focus_set()
        self.err = ctk.CTkLabel(self.body, text="", text_color="#e05555")
        self.err.pack()
        ctk.CTkButton(self.body, text="Desbloquear", height=40, command=self._login).pack(fill="x", pady=10)

    def _login(self):
        vault = Vault(VAULT_DIR / f"{self.profile.get()}.shadow")
        try:
            ok = vault.unlock(self.pw.get())
        except (OSError, ValueError, KeyError):
            ok = False
        if ok:
            self.app.open_vault(vault)
        else:
            self.pw.delete(0, "end")
            self.err.configure(text="Contraseña incorrecta o perfil dañado")

    def _build_create(self):
        self.name = ctk.CTkEntry(self.body, placeholder_text="Nombre del perfil", height=40)
        self.name.pack(fill="x", pady=6)
        self.pw1 = ctk.CTkEntry(self.body, placeholder_text="Contraseña maestra (mín. 8 caracteres)",
                                show="•", height=40)
        self.pw1.pack(fill="x", pady=6)
        self.pw2 = ctk.CTkEntry(self.body, placeholder_text="Repite la contraseña", show="•", height=40)
        self.pw2.pack(fill="x", pady=6)
        self.pw2.bind("<Return>", lambda e: self._create())
        self.err = ctk.CTkLabel(self.body, text="", text_color="#e05555", wraplength=340)
        self.err.pack()
        ctk.CTkButton(self.body, text="Crear perfil", height=40, command=self._create).pack(fill="x", pady=10)

    def _create(self):
        name = self.name.get().strip()
        pw1, pw2 = self.pw1.get(), self.pw2.get()
        if not re.fullmatch(r"[\w \-]{1,40}", name):
            self.err.configure(text="Nombre inválido: usa letras, números, espacios o guiones.")
        elif len(pw1) < 8:
            self.err.configure(text="La contraseña debe tener al menos 8 caracteres.")
        elif pw1 != pw2:
            self.err.configure(text="Las contraseñas no coinciden.")
        elif (VAULT_DIR / f"{name}.shadow").exists():
            self.err.configure(text="Ya existe un perfil con ese nombre.")
        else:
            vault = Vault(VAULT_DIR / f"{name}.shadow")
            vault.create(pw1)
            self.app.open_vault(vault)


class ShadowApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("980x640")
        self.minsize(820, 560)
        self.vault: Vault | None = None
        self.current: ctk.CTkFrame | None = None
        self.show_login()

    def _swap(self, frame):
        if self.current is not None:
            self.current.destroy()
        self.current = frame
        frame.pack(fill="both", expand=True)

    def show_login(self):
        self.vault = None
        self._swap(AuthFrame(self, self))

    def open_vault(self, vault: Vault):
        self.vault = vault
        self._swap(MainFrame(self, self))

    def copy(self, text: str):
        self.clipboard_clear()
        self.clipboard_append(text)
        # Borra el portapapeles a los 20 s para no dejar contraseñas expuestas
        self.after(20000, lambda: self._clear_clipboard(text))

    def _clear_clipboard(self, text: str):
        try:
            if self.clipboard_get() == text:
                self.clipboard_clear()
        except tk.TclError:
            pass


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")
    ShadowApp().mainloop()
