================================================================================
CONTEXTO DEL PROYECTO: SHADOW
================================================================================

1. IDENTIDAD Y FLUJO DE TRABAJO
- Proyecto: Shadow (gestor de contraseñas / bóveda con interfaz Qt/PySide6).
- Convención de nombres: NO se manejan versiones (nada de v3, v4, v5, etc.). El
  archivo principal es `shadow.py` y se actualiza sobrescribiendo los archivos
  existentes.
- Enfoque de colaboración: revisar diagnósticos y propuestas antes de aplicar
  cambios grandes; entregar archivos completos listos para reemplazar.

2. ESTADO DE LA INTERFAZ Y DISEÑO (UI/UX)
- Estilo visual: paleta oscura con acentos cian (pendiente decidir si se agrega
  tema claro o paleta alternativa).
- Barra superior: distribuida en dos filas (título y botones arriba; buscador
  a ancho completo abajo) para evitar superposiciones.
- Diseño adaptable (responsive):
  - En ventanas estrechas (menos de 720 px de ancho), la lista pasa arriba con
    altura limitada (aprox. 150 px, desplazable) y el panel de detalle ocupa
    todo el ancho para evitar cortes horizontales en tamaños mínimos como
    560x460.
  - El margen se reduce con menos de 560 px de alto; la lista estrecha usa
    cerca del 32 % del alto (mínimo 140 px), en lugar de los 150 px fijos.
  - Sin desplazamiento horizontal en el detalle; los botones inferiores se
    apilan si no caben. Formulario de entrada: ancho mínimo 400 px.
- Selección en el árbol: fila completa azul (#14457f) con texto blanco; los
  iconos conservan sus colores.
- Fundido de 160 ms al cambiar entre acceso y bóveda.
- Detalle de entradas:
  - Icono de globo en morado para el bloque "Sitio web" (corregido el hueco
    vacío anterior).
  - Avisos en lista: mensajes claros cuando el perfil está vacío o cuando la
    búsqueda no arroja resultados.
- Observaciones de accesibilidad/escalado detectadas:
  - Persisten algunos tamaños de fuente fijos en píxeles en la hoja de estilo y
    ajustes de altura/espaciado en ventana pequeña (560x460) con el árbol de
    carpetas.

3. ATAJOS DE TECLADO
- Activos:
  - Ctrl+N: Nueva entrada
  - Ctrl+F: Enfocar y seleccionar el buscador
  - Ctrl+E: Editar la entrada seleccionada
  - Ctrl+L: Cerrar sesión (antes rotulado «Bloquear»)
  - Ctrl+S: Guardar dentro del formulario
  - F1: Mostrar lista de atajos
  - Ctrl+Shift+N (Ctrl+Mayús+N): Crear carpeta
  - Ctrl+Shift+D (Ctrl+Mayús+D): Eliminar carpeta
- Eliminados por decisión del usuario:
  - Ctrl+Shift+U (copiar usuario)
  - Ctrl+Shift+C (copiar contraseña)
  - Esc en el buscador (borrar búsqueda)
- Acciones sin atajo global / por clic derecho:
  - Eliminar entrada: botón de la lista o del detalle; no tiene atajo (para evitar choques con Supr y borrados
    accidentales); disponible vía clic derecho.
  - Copiar usuario / contraseña: disponible vía clic derecho sobre la entrada.

4. ORGANIZACIÓN POR CARPETAS
- Estructura: carpetas con subcarpetas (campo "parent"; versiones anteriores las
  muestran en un solo nivel).
- Relación: cada entrada puede pertenecer a una carpeta o quedar sin carpeta.
- Gestión:
  - Crear: botón "+ Carpeta" o Ctrl+Shift+N (nivel principal); subcarpeta desde
    el panel de la carpeta o clic derecho. No se repiten nombres en un mismo nivel.
  - Eliminar: el botón "Eliminar" borra la carpeta o entrada seleccionada, con
    confirmación; Ctrl+Shift+D solo carpetas. El contenido sube un nivel.
  - Mover entradas: arrastrar y soltar sobre una carpeta (soltar en espacio
    vacío las saca de la carpeta; las carpetas no se arrastran) o desde el
    menú contextual (clic derecho -> "Mover a").
  - Nueva entrada: hereda la carpeta activa/seleccionada si aplica.
  - Búsqueda: coincide también por nombre de carpeta; si coincide, muestra sus
    entradas (incluyendo carpetas vacías coincidentes).
- Persistencia y compatibilidad:
  - Las carpetas se almacenan cifradas en un campo aparte del perfil para
    mantener retrocompatibilidad con lecturas previas de Shadow.

5. PRUEBAS Y LIMITACIONES CONOCIDAS
- Verificado en modo sin pantalla (offscreen): compilación, carga/guardado de
  perfiles, rechazo de contraseña incorrecta, atajos vigentes, búsqueda con
  carpetas, retrocompatibilidad y pruebas automatizadas (20 pruebas reportadas).
- Pendiente de validación manual en entorno de escritorio real (Windows/Linux):
  - Arrastrar y soltar real con ratón sobre el árbol de carpetas.
  - Comportamiento real del portapapeles y borrado temporizado (20 s).
  - Fuentes sustituidas en entornos headless vs. fuentes del sistema.
  - Densidad y usabilidad del árbol en 560x460.

6. MEJORAS Y DECISIONES PENDIENTES (BACKLOG)
- Arranque lento (reportado): sin optimizar. Falta saber cómo se ejecuta
  (python o .exe), en qué sistema y cuánto tarda.
- Última revisión (sin pantalla, Linux): compilación, abrir perfil, contraseña
  incorrecta, búsqueda, mover entrada, cerrar sesión y capturas. No se
  repitieron las 20 pruebas reportadas ni se probó en Windows.
- Seguridad y almacenamiento: permisos 600 en Linux, copia de seguridad (.bak)
  antes de sobrescribir, límite de intentos, bloqueo automático por inactividad.
- Arquitectura y empaquetado: separar core/ (cifrado, bóveda, esquema) de la
  UI; definir estrategia de Android (mantener PySide6 en escritorio vs. migrar
  a Flet); pruebas con pytest; workflow de GitHub con icono y versión desde
  etiquetas.
- Documentación y repo: actualizar README (eliminar referencias antiguas a
  Tkinter / ~/.shadow/), corregir `.gitignore` (con punto inicial) y añadir
  capturas actuales.

7. COPIA DE SEGURIDAD EN GOOGLE DRIVE
- Botón «Crear copia de seguridad» en la pantalla de inicio; sube todos los
  .shadow sin descifrarlos a Drive (carpeta Shadow/<fecha hora>), conserva 5.
- Permiso drive.file; no se guarda la sesión. Módulo: cloud.py.
- Credenciales: secreto de GitHub GOOGLE_CLIENT_JSON -> google_client.json
  (no subir al repositorio; añadirlo a .gitignore).
- App de Google en modo «Prueba» (solo usuarios de prueba). Falta publicarla.
- Sin botón Restaurar: descargar el .shadow y ponerlo junto al programa.
- Pendiente: prueba real con Google y del ejecutable (Windows/Linux).
================================================================================
