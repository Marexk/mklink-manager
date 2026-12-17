# MkLink Manager (Rust + WebView2 Portable)

Aplicación de escritorio **100% portable** escrita en **Rust** con interfaz **HTML + Tailwind CSS** ejecutada en una ventana nativa de **Microsoft Edge WebView2** (`wry` + `tao`). Automatiza la creación, reversión (deshacer) y restauración de enlaces simbólicos (`/D`), enlaces duros (`/H`) y uniones de directorios (`/J`, por defecto) en Windows usando `mklink`.

## 100% Portable — Sin residuos en AppData

- **WebView2 aislado en su propia raíz**: Todos los datos temporales/caché de WebView2 se guardan exclusivamente en `.webview2/` junto a `mklink-manager.exe` (mediante `WebContext::new(Some(exe_dir/.webview2))` y `WEBVIEW2_USER_DATA_FOLDER`).
- **Cero huella en el sistema**: No crea carpetas en `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%` ni claves en el Registro de Windows. Para desinstalarlo, basta con borrar su carpeta.
- **Sin consola negra**: En compilación `--release` se abre directamente como aplicación de escritorio nativa sin ventana de comandos.

## Características principales

- **Selector de tipo `mklink`**: `/J` (Unión de directorios, opción por defecto), `/D` (Enlace simbólico de directorio) y `/H` (Enlace duro de archivo en el mismo volumen NTFS).
- **Manifest por unidad (`X:\mklink\mklink.json`)**: Al mover por ejemplo `C:\Users\PC\AppData\Local\Athena` hacia `D:`, crea:
  - `D:\mklink\Athena` (archivos reales)
  - `D:\mklink\mklink.json` (registro atómico por unidad para deshacer o recrear enlaces)
- **Detección y cierre autorizado de procesos**: Combina **Windows Restart Manager (`rstrtmgr.dll`)** y `sysinfo` para detectar programas usando la carpeta origen (al crear y al deshacer) y solicita confirmación explícita al usuario antes de cerrarlos.
- **Barra de progreso en tiempo real**: Copia en bloques de 256 KB con verificación de espacio libre, velocidad en MB/s, contador de archivos/bytes por SSE y **rollback automático** si `mklink` falla.
- **Restauración para instalaciones nuevas de Windows**: Lee el `mklink.json` de cualquier unidad, inspecciona el estado de cada entrada y permite recrear todos los enlaces en un clic (con respaldo opcional `.bak` si una app recreó una carpeta vacía).

## Requisitos

- Windows 10 / 11 con **Microsoft Edge WebView2 Runtime** (preinstalado en Windows 11 y la mayoría de Windows 10).
- Para compilar desde código fuente: [Rust (`rustup` + `cargo`)](https://rustup.rs/) con el target `x86_64-pc-windows-msvc`.

## Compilar y ejecutar localmente

```powershell
# Compilar binario portable en target\release\mklink-manager.exe
cargo build --release

# O ejecutar en modo desarrollo
cargo run
```

> **Nota sobre permisos**: Las uniones de directorios (`/J`) y enlaces duros (`/H`) funcionan normalmente sin elevar privilegios. Los enlaces simbólicos (`/D`) requieren ejecutar como Administrador o activar el **Modo de desarrollador** en Windows.

## Publicar una Release en GitHub

El repositorio incluye workflows en `.github/workflows/`:

- **`ci.yml`**: Verifica `cargo check` en `windows-latest` en cada push o pull request.
- **`release.yml`**: Compila `mklink-manager.exe`, empaqueta la versión portable (`mklink-manager-<tag>-windows-x64-portable.zip`), el código fuente (`mklink-manager-<tag>-source.zip`) y sus checksums (`SHA256SUMS.txt`), y publica la Release automáticamente.

Para crear una nueva Release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

También puedes lanzarla manualmente desde la pestaña **Actions → Release (Windows Portable & Source) → Run workflow**.

## Estructura del proyecto

```text
mklink-manager/
├── .github/
│   └── workflows/
│       ├── ci.yml         # Verificación automática en Windows
│       └── release.yml    # Compilación portable + release + source zip
├── .gitignore
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs            # Ventana nativa WebView2 portable + servidor local Axum/SSE
│   ├── models.rs          # Estructuras del manifest, unidades, procesos y progreso
│   ├── drives.rs          # Detección de unidades Windows, espacio libre y permisos
│   ├── manifest.rs        # Lectura/escritura atómica de X:\mklink\mklink.json
│   ├── processes.rs       # Windows Restart Manager + sysinfo (detección y cierre)
│   └── fs_ops.rs          # Movimiento con progreso, rollback, mklink, undo y restore
└── ui/
    └── index.html         # Interfaz completa en HTML + Tailwind CSS + JS
```
