# Shadow 🔐

Gestor de datos y contraseñas con cifrado fuerte. Versión de escritorio para Windows y Linux, hecha con PySide6 (Qt).

## Características
- Perfiles protegidos con contraseña maestra (clave derivada con scrypt y cifrado Fernet/AES).
- Entradas con tipo (correo, banco, redes sociales, trabajo, compras, juegos u otro), cada una con su icono.
- Campos adicionales debajo de la contraseña: correo electrónico, teléfono, usuario u otro, con nombre y valor propios.
- Buscar por título, usuario, URL, tipo o valor de cualquier campo.
- Clic en una entrada para verla; clic derecho para ver, editar, copiar o eliminar.
- Borrar un perfil completo, confirmando con su contraseña maestra.
- Generador de contraseñas seguras.
- Copiar al portapapeles con borrado automático a los 20 segundos.

## Dónde se guardan los datos
Los perfiles se guardan en la **misma carpeta que `shadow.py`** (o el ejecutable compilado), con extensión `.shadow`. Cada archivo está cifrado.

Para hacer una copia de seguridad, copia los archivos `.shadow`. Si olvidas la contraseña maestra, **los datos no se pueden recuperar**.

## Ejecutar desde el código
```bash
pip install -r requirements.txt
python shadow.py
```

En Linux, si Qt muestra un error sobre `xcb`, instala esta librería:
```bash
sudo apt install libxcb-cursor0
```

## Compilar ejecutables
Cada `push` a `main` o cada etiqueta `v*` compila automáticamente:
- `shadow-Linux` → ejecutable `shadow`
- `shadow-Windows` → `shadow.exe`

Descárgalos desde la pestaña **Actions** → ejecución → **Artifacts**.

## Seguridad
- Los archivos `.shadow` están cifrados, pero **no los subas nunca al repositorio**. El archivo `.gitignore` ya los excluye.
- La contraseña maestra es lo único que protege tus datos: usa una que no hayas usado en otro sitio.

## Hoja de ruta
- Versión para Android (en planificación).
