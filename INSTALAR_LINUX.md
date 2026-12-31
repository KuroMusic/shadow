# Cómo instalar Shadow en Linux (paso a paso)

No necesitas saber usar la consola: solo copiar y pegar.

**Abrir la terminal:** pulsa `Ctrl` + `Alt` + `T` (o busca «Terminal» en el menú de aplicaciones).
**Pegar en la terminal:** `Ctrl` + `Mayús` + `V`. Después pulsa `Enter`.
Si pide tu contraseña, es la de tu computador. Al escribirla no se ve nada: es normal.

Sigue **solo una** de las dos opciones.

## Opción A: tengo el programa ya compilado (recomendada)

1. Abre tu **Carpeta personal** y crea dentro una carpeta llamada `Shadow`.
2. En GitHub, entra en **Releases** y descarga el archivo para Linux. Si es un `.zip`, haz clic derecho → **Extraer**.
3. Mueve el programa a la carpeta `Shadow` y cámbiale el nombre a `shadow` (todo en minúsculas).
4. Clic derecho sobre `shadow` → **Propiedades** → **Permisos** → activa **Permitir ejecutar como un programa**.
5. Continúa en «Crear el acceso en el menú».

## Opción B: tengo los archivos del código (`shadow.py` y `cloud.py`)

1. Crea la carpeta `Shadow` en tu **Carpeta personal** y pon dentro los dos archivos.
2. Abre la terminal y pega lo que corresponda a tu sistema:

   Ubuntu, Linux Mint o Debian:

       sudo apt update && sudo apt install -y python3-venv libxcb-cursor0

   Fedora:

       sudo dnf install -y python3 xcb-util-cursor

3. Pega esto (necesita internet y puede tardar varios minutos):

       cd ~/Shadow && python3 -m venv .venv && .venv/bin/pip install PySide6 cryptography google-auth-oauthlib requests

4. Pega esto para crear el archivo de arranque:

       printf '#!/bin/sh\nexec "$HOME/Shadow/.venv/bin/python" "$HOME/Shadow/shadow.py"\n' > ~/Shadow/shadow && chmod +x ~/Shadow/shadow

La copia en Google Drive solo funciona en esta opción si además tienes el archivo `google_client.json` en la carpeta.

## Crear el acceso en el menú (las dos opciones)

Copia el bloque completo, pégalo en la terminal y pulsa `Enter`:

    mkdir -p ~/.local/share/applications
    cat > ~/.local/share/applications/shadow.desktop <<FIN
    [Desktop Entry]
    Type=Application
    Name=Shadow
    Comment=Gestor de contraseñas cifrado
    Exec="$HOME/Shadow/shadow"
    Icon=dialog-password
    Terminal=false
    Categories=Utility;
    FIN

Abre el menú de aplicaciones y busca **Shadow**. Si no aparece, cierra la sesión del computador y vuelve a entrar.

## Primer uso

1. Elige **Crear perfil**, pon un nombre y una contraseña maestra larga.
2. **No la olvides: no hay forma de recuperarla.**

## Tus datos

- Cada perfil es un archivo `.shadow` dentro de `~/Shadow`. **No borres esa carpeta.**
- El archivo `.shadow.bak` es la versión anterior. Si el perfil se daña, haz una copia de ambos, y cambia el nombre del `.bak` quitándole `.bak` del final.

## Actualizar

Cierra Shadow y reemplaza solo el programa (opción A) o `shadow.py` y `cloud.py` (opción B). No toques los archivos `.shadow`.

## Si no abre

Pega esto en la terminal y envía el mensaje que aparezca a quien te dio el programa:

    ~/Shadow/shadow
