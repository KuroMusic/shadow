# Shadow 🔐

Gestor de datos y contraseñas con cifrado fuerte, interfaz moderna y soporte para Windows y Linux.

## Características
- Perfiles protegidos con contraseña maestra (clave derivada con scrypt + cifrado Fernet/AES).
- Guardar, buscar, editar y eliminar entradas (título, usuario, contraseña, URL, notas).
- Generador de contraseñas seguras.
- Copiar al portapapeles con borrado automático a los 20 segundos.
- Los datos se guardan cifrados en `~/.shadow/` (Linux) o `C:\Users\<tú>\.shadow\` (Windows).

## Ejecutar desde el código
```bash
pip install -r requirements.txt
python shadow.py
```
En Linux, si falta Tkinter: `sudo apt install python3-tk`.

## Compilar ejecutables
Cada `push` con etiqueta `v*` (o ejecución manual) compila automáticamente:
- `shadow-Linux` → ejecutable `shadow`
- `shadow-Windows` → `shadow.exe`

Descárgalos desde la pestaña **Actions** → ejecución → **Artifacts**.

## Seguridad
Si olvidas la contraseña maestra, los datos **no se pueden recuperar**. Haz copias de seguridad de los archivos `.shadow`.
