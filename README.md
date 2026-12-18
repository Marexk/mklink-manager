# MkLink Manager (Rust + WebView2 Portable)

Aplicación de escritorio **100% portable** escrita en **Rust** con interfaz **HTML + Tailwind CSS** ejecutada en una ventana nativa de **Microsoft Edge WebView2** (`wry` + `tao`). Automatiza la creación, reversión (deshacer) y restauración de enlaces simbólicos (`/D`), enlaces duros (`/H`) y uniones de directorios (`/J`, por defecto) en Windows usando `mklink`, e incorpora un **analizador paralelo de espacio en disco con mapas de árbol (Squarified Treemap)** escrito desde cero en Rust.

## 100% Portable — Sin residuos en AppData

- **WebView2 aislado en su propia raíz**: Todos los datos temporales/caché de WebView2 se guardan exclusivamente en `.webview2/` junto a `mklink-manager.exe` (mediante `WebContext::new(Some(exe_dir/.webview2))` y `WEBVIEW2_USER_DATA_FOLDER`).
- **Cero huella en el sistema**: No crea carpetas en `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%` ni claves en el Registro de Windows. Para desinstalarlo, basta con borrar su carpeta.
- **Sin consola negra**: En compilación `--release` se abre directamente como aplicación de escritorio nativa sin ventana de comandos.

## Características principales

- **Analizador paralelo de espacio y Treemap (implementado desde cero en Rust)**:
  - Botón **Analizar** en cada tarjeta de unidad (incluida `C:` incluso sin permisos de Administrador).
  - Escaneo paralelo multihilo con `rayon` que omite automáticamente junctions y symlinks para evitar bucles o doble conteo.
  - Cálculo acumulado de espacio ocupado, ranking de carpetas pesadas y desglose por tipo/extensión de archivo.
  - Mapa de árbol interactivo (**Squarified Treemap**) en `<canvas>` con sombreado tipo cojín, tooltips, navegación hacia subcarpetas (drill-down), breadcrumbs y botón **Mover con MkLink** en un clic para enviar cualquier carpeta pesada directamente al formulario de enlace.
- **Selector de tipo `mklink` y protección de permisos**: `/J` (Unión de directorios, por defecto), `/D` (Enlace simbólico de directorio, habilitado solo con Administrador) y `/H` (Enlace duro de archivo en el mismo volumen NTFS). Bloquea preventivamente mover hacia `C:` o rutas protegidas del sistema sin Administrador.
- **Manifest por unidad (`X:\mklink\mklink.json`)**: Al mover por ejemplo `C:\Users\PC\AppData\Local\Athena` hacia `D:`, crea:
  - `D:\mklink\Athena` (archivos reales)
  - `D:\mklink\mklink.json` (registro atómico por unidad para deshacer o recrear enlaces)
- **Detección y cierre autorizado de procesos**: Combina **Windows Restart Manager (`rstrtmgr.dll`)** y `sysinfo` para detectar programas usando la carpeta origen (al crear y al deshacer) y solicita confirmación explícita al usuario antes de cerrarlos.
- **Barra de progreso en tiempo real y rollback automático**: Copia en bloques de 256 KB con verificación de espacio libre, velocidad en MB/s, contador de archivos/bytes por SSE y reversión automática si `mklink` falla.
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

## Publicar una Release en GitHub

El repositorio incluye workflows en `.github/workflows/`:

- **`ci.yml`**: Verifica `cargo check` en `windows-latest` en cada push o pull request.
- **`release.yml`**: Compila `mklink-manager.exe`, empaqueta la versión portable (`mklink-manager-<tag>-windows-x64-portable.zip`), el código fuente (`mklink-manager-<tag>-source.zip`) y sus checksums (`SHA256SUMS.txt`), y publica la Release automáticamente.

```bash
git tag v1.1.0
git push origin v1.1.0
```

También puedes lanzarla manualmente desde **Actions → Release (Windows Portable & Source) → Run workflow**.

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
│   ├── analyzer.rs        # Escaneo paralelo (Rayon), cálculo de espacio y Squarified Treemap
│   ├── models.rs          # Estructuras del manifest, unidades, procesos y progreso
│   ├── drives.rs          # Detección de unidades Windows, espacio libre y permisos
│   ├── manifest.rs        # Lectura/escritura atómica de X:\mklink\mklink.json
│   ├── processes.rs       # Windows Restart Manager + sysinfo (detección y cierre)
│   └── fs_ops.rs          # Movimiento con progreso, rollback, mklink, undo y restore
└── ui/
    └── index.html         # Interfaz completa en HTML + Tailwind CSS + Canvas Treemap
```
