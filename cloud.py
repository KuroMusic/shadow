"""Copia de seguridad de un perfil .shadow en Google Drive.

No guarda la sesión de Google: cada copia pide autorización en el navegador.
Los archivos se suben tal como están (cifrados); aquí nunca se descifran.
"""
import re
from datetime import datetime
from pathlib import Path

from google.auth.transport.requests import AuthorizedSession
from google_auth_oauthlib.flow import InstalledAppFlow

SCOPES = ["https://www.googleapis.com/auth/drive.file"]  # solo archivos creados por Shadow
CLIENT_FILE = Path(__file__).resolve().parent / "google_client.json"
API = "https://www.googleapis.com/drive/v3/files"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
FOLDER_MIME = "application/vnd.google-apps.folder"
ROOT_NAME = "Shadow"
KEEP = 5
TIMEOUT = 60
STAMP = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}-\d{2}-\d{2}")


class BackupError(Exception):
    """Error con un mensaje listo para mostrar al usuario."""


def authorize() -> AuthorizedSession:
    if not CLIENT_FILE.exists():
        raise BackupError("Falta google_client.json: esta compilación no tiene la copia en la nube.")
    flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_FILE), SCOPES)
    creds = flow.run_local_server(
        port=0,
        timeout_seconds=180,
        access_type="online",  # sin token de larga duración
        prompt="select_account",
        authorization_prompt_message="",
        success_message="Autorización recibida. Ya puedes cerrar esta pestaña y volver a Shadow.",
    )
    return AuthorizedSession(creds)


def _json(response) -> dict:
    response.raise_for_status()
    return response.json()


def _folders(session, query: str) -> list[dict]:
    found, page = [], None
    while True:
        params = {"q": f"mimeType='{FOLDER_MIME}' and trashed=false and {query}",
                  "fields": "nextPageToken,files(id,name)", "pageSize": 100}
        if page:
            params["pageToken"] = page
        data = _json(session.get(API, params=params, timeout=TIMEOUT))
        found += data.get("files", [])
        page = data.get("nextPageToken")
        if not page:
            return found


def _create_folder(session, name: str, parent: str | None = None) -> str:
    meta = {"name": name, "mimeType": FOLDER_MIME}
    if parent:
        meta["parents"] = [parent]
    return _json(session.post(API, json=meta, timeout=TIMEOUT))["id"]


def _upload(session, name: str, content: bytes, parent: str) -> None:
    start = session.post(UPLOAD, params={"uploadType": "resumable"},
                         json={"name": name, "parents": [parent]}, timeout=TIMEOUT)
    start.raise_for_status()
    session.put(start.headers["Location"], data=content,
                headers={"Content-Type": "application/octet-stream"},
                timeout=TIMEOUT).raise_for_status()


def _prune(session, root: str) -> None:
    """Envía a la papelera las copias completas más antiguas del perfil (recuperables 30 días)."""
    copies = sorted((f for f in _folders(session, f"'{root}' in parents")
                     if STAMP.fullmatch(f["name"])), key=lambda f: f["name"], reverse=True)
    for old in copies[KEEP:]:
        session.patch(f"{API}/{old['id']}", json={"trashed": True},
                      timeout=TIMEOUT).raise_for_status()


def _quote(text: str) -> str:
    """Escapa un valor para usarlo en una consulta de Drive."""
    return text.replace("\\", "\\\\").replace("'", "\\'")


def _child_folder(session, name: str, parent: str | None = None) -> str:
    """Devuelve la carpeta con ese nombre, creándola si no existe."""
    query = f"name='{_quote(name)}'"
    if parent:
        query += f" and '{parent}' in parents"
    found = _folders(session, query)
    return found[0]["id"] if found else _create_folder(session, name, parent)


def upload_backup(session, name: str, content: bytes, now: datetime | None = None) -> str:
    root = _child_folder(session, ROOT_NAME)
    profile = _child_folder(session, Path(name).stem, root)
    stamp = (now or datetime.now()).strftime("%Y-%m-%d %H-%M-%S")
    # se marca como incompleta hasta subir todo: así no desplaza a una copia buena
    folder = _create_folder(session, f"{stamp} (incompleta)", profile)
    _upload(session, name, content, folder)
    session.patch(f"{API}/{folder}", json={"name": stamp}, timeout=TIMEOUT).raise_for_status()
    try:
        _prune(session, profile)
    except OSError:  # los errores de requests derivan de OSError
        pass  # la copia ya está hecha; se limpiará la próxima vez
    return stamp


def backup(path: Path) -> str:
    """Sube solo el perfil indicado y devuelve un mensaje de éxito."""
    if not path.is_file():
        raise BackupError("No se encontró el archivo del perfil.")
    content = path.read_bytes()
    stamp = upload_backup(authorize(), path.name, content)
    return f"Copia «{stamp}» de «{path.stem}» guardada en tu Drive, carpeta Shadow/{path.stem}."
