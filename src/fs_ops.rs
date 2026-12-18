use crate::drives::{extract_drive_letter, get_free_space, is_elevated};
use crate::manifest::{
    is_reparse_point, mklink_root_dir, normalize_drive, read_manifest, remove_entry,
    resolve_target_path, upsert_entry,
};
use crate::models::{LinkEntry, LinkType, MoveStrategy, ProgressEvent};
use crate::processes::{find_locking_processes, relaunch_closed_processes, terminate_processes, ClosedProcessInfo};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use walkdir::WalkDir;

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const COPY_BUF_SIZE: usize = 256 * 1024; // 256 KB

/// Detecta rutas protegidas del sistema en C: que requieren permisos de Administrador.
fn is_protected_system_path(path: &str) -> bool {
    let lower = path.trim().replace('/', "\\").to_ascii_lowercase();
    let protected = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
    ];
    protected
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(&format!("{}\\", prefix)))
}

/// Bloqueo temporal en la ruta origen durante el movimiento (modo Aislamiento estricto):
/// Crea un archivo exclusivo de 0 bytes en `path` (`share_mode(0)`) para impedir que otra app
/// recree la carpeta origen o escriba en ella mientras se realiza la copia.
struct SourcePathGuard {
    path: PathBuf,
    handle: Option<File>,
}

impl SourcePathGuard {
    fn acquire(path: &Path) -> Option<Self> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(windows)]
        {
            opts.share_mode(0);
        }
        opts.open(path).ok().map(|file| Self {
            path: path.to_path_buf(),
            handle: Some(file),
        })
    }

    fn release(mut self) {
        self.handle.take();
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for SourcePathGuard {
    fn drop(&mut self) {
        if self.handle.take().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Marca todos los archivos escribibles de un árbol como solo lectura y devuelve la lista
/// exacta de archivos modificados para poder restaurar sus permisos originales.
fn set_tree_readonly(root: &Path) -> Vec<PathBuf> {
    let mut modified = Vec::new();
    if root.is_file() {
        if let Ok(meta) = fs::metadata(root) {
            let mut perms = meta.permissions();
            if !perms.readonly() {
                perms.set_readonly(true);
                if fs::set_permissions(root, perms).is_ok() {
                    modified.push(root.to_path_buf());
                }
            }
        }
        return modified;
    }

    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            let p = entry.path();
            if let Ok(meta) = entry.metadata() {
                let mut perms = meta.permissions();
                if !perms.readonly() {
                    perms.set_readonly(true);
                    if fs::set_permissions(p, perms).is_ok() {
                        modified.push(p.to_path_buf());
                    }
                }
            }
        }
    }
    modified
}

/// Restaura el atributo escribible en los archivos que originalmente no eran de solo lectura.
fn restore_writable(paths: &[PathBuf]) {
    for p in paths {
        if let Ok(meta) = fs::metadata(p) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(p, perms);
            }
        }
    }
}

/// Quita el atributo de solo lectura en los archivos copiados en destino que correspondían a `modified_src`.
fn restore_writable_in_target(src_root: &Path, dst_root: &Path, modified_src: &[PathBuf]) {
    if src_root.is_file() {
        if !modified_src.is_empty() {
            restore_writable(&[dst_root.to_path_buf()]);
        }
        return;
    }
    let dst_paths: Vec<PathBuf> = modified_src
        .iter()
        .filter_map(|p| p.strip_prefix(src_root).ok().map(|rel| dst_root.join(rel)))
        .collect();
    restore_writable(&dst_paths);
}

/// Cierra procesos no críticos que sigan usando `source` justo antes de vaciar/reemplazar y enlazar,
/// devolviendo los datos de los procesos cerrados para poder reabrirlos al finalizar.
fn close_locking_before_link(source: &Path, approved_pids: &[u32]) -> Vec<ClosedProcessInfo> {
    let mut pids_to_kill: Vec<u32> = approved_pids.to_vec();
    let detected = find_locking_processes(&[source]);
    for proc_info in detected {
        if !proc_info.is_critical && !pids_to_kill.contains(&proc_info.pid) {
            pids_to_kill.push(proc_info.pid);
        }
    }
    if !pids_to_kill.is_empty() {
        terminate_processes(&pids_to_kill).unwrap_or_default()
    } else {
        Vec::new()
    }
}

fn emit(tx: &broadcast::Sender<ProgressEvent>, ev: ProgressEvent) {
    let _ = tx.send(ev);
}

/// Ejecuta `cmd /C mklink <flag> <link> <target>` sin mostrar ventana de consola.
pub fn run_mklink(link_type: LinkType, link_path: &Path, target_path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("cmd");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args([
            "/C",
            "mklink",
            link_type.as_flag(),
            &link_path.to_string_lossy(),
            &target_path.to_string_lossy(),
        ]);

        let output = cmd
            .output()
            .map_err(|e| format!("No se pudo ejecutar cmd /C mklink: {}", e))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(format!(
                "mklink {} falló: {} (Nota: /D requiere ejecutar como Administrador o activar el Modo de Desarrollador de Windows).",
                link_type.as_flag(),
                detail
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (link_type, link_path, target_path);
        Err("mklink solo está disponible en Windows.".to_string())
    }
}

/// Calcula la cantidad total de archivos y bytes dentro de una ruta (carpeta o archivo).
fn scan_size(path: &Path) -> Result<(u64, u64), String> {
    if path.is_file() {
        let meta = fs::metadata(path)
            .map_err(|e| format!("No se pudo leer metadatos de {}: {}", path.display(), e))?;
        return Ok((1, meta.len()));
    }

    let mut files = 0u64;
    let mut bytes = 0u64;
    for entry in WalkDir::new(path).into_iter() {
        let entry = entry.map_err(|e| format!("Error escaneando {}: {}", path.display(), e))?;
        if entry.file_type().is_file() {
            files += 1;
            if let Ok(meta) = entry.metadata() {
                bytes += meta.len();
            }
        }
    }
    Ok((files, bytes))
}

/// Copia recursivamente un archivo o directorio en bloques de 256 KB reportando progreso real por SSE.
fn copy_with_progress(
    src: &Path,
    dst: &Path,
    total_files: u64,
    total_bytes: u64,
    job_id: &str,
    operation: &str,
    status_label: &str,
    tx: &broadcast::Sender<ProgressEvent>,
) -> Result<(), String> {
    let start = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let mut files_done = 0u64;
    let mut bytes_done = 0u64;
    let mut buf = vec![0u8; COPY_BUF_SIZE];

    let copy_single_file = |from: &Path,
                            to: &Path,
                            files_done: &mut u64,
                            bytes_done: &mut u64,
                            last_emit: &mut Instant,
                            buf: &mut [u8]|
     -> Result<(), String> {
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("No se pudo crear carpeta destino {}: {}", parent.display(), e)
            })?;
        }
        let mut reader = File::open(from)
            .map_err(|e| format!("No se pudo abrir archivo origen {}: {}", from.display(), e))?;
        let mut writer = File::create(to)
            .map_err(|e| format!("No se pudo crear archivo destino {}: {}", to.display(), e))?;

        let current_label = from
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| from.to_string_lossy().to_string());

        loop {
            let n = reader
                .read(buf)
                .map_err(|e| format!("Error leyendo {}: {}", from.display(), e))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("Error escribiendo {}: {}", to.display(), e))?;
            *bytes_done += n as u64;

            if last_emit.elapsed() >= Duration::from_millis(75) {
                let elapsed_secs = start.elapsed().as_secs_f64().max(0.05);
                let speed_bps = (*bytes_done as f64 / elapsed_secs) as u64;
                let percent = if total_bytes > 0 {
                    ((*bytes_done as f64 / total_bytes as f64) * 100.0).min(95.0)
                } else if total_files > 0 {
                    ((*files_done as f64 / total_files as f64) * 100.0).min(95.0)
                } else {
                    50.0
                };

                emit(
                    tx,
                    ProgressEvent {
                        job_id: job_id.to_string(),
                        operation: operation.to_string(),
                        phase: "moving".to_string(),
                        message: status_label.to_string(),
                        current_file: current_label.clone(),
                        files_done: *files_done,
                        total_files,
                        bytes_done: *bytes_done,
                        total_bytes,
                        percent,
                        speed_bps,
                        finished: false,
                        error: None,
                    },
                );
                *last_emit = Instant::now();
            }
        }

        writer
            .flush()
            .map_err(|e| format!("Error finalizando escritura en {}: {}", to.display(), e))?;
        *files_done += 1;
        Ok(())
    };

    if src.is_file() {
        copy_single_file(src, dst, &mut files_done, &mut bytes_done, &mut last_emit, &mut buf)?;
    } else {
        fs::create_dir_all(dst)
            .map_err(|e| format!("No se pudo crear carpeta destino {}: {}", dst.display(), e))?;

        for entry in WalkDir::new(src).into_iter() {
            let entry = entry.map_err(|e| format!("Error recorriendo {}: {}", src.display(), e))?;
            let rel = entry
                .path()
                .strip_prefix(src)
                .map_err(|e| format!("Error calculando ruta relativa: {}", e))?;
            let dest_path = dst.join(rel);

            if entry.file_type().is_dir() {
                fs::create_dir_all(&dest_path).map_err(|e| {
                    format!("No se pudo crear subcarpeta {}: {}", dest_path.display(), e)
                })?;
            } else if entry.file_type().is_file() {
                copy_single_file(
                    entry.path(),
                    &dest_path,
                    &mut files_done,
                    &mut bytes_done,
                    &mut last_emit,
                    &mut buf,
                )?;
            }
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(0.05);
    let speed_bps = (bytes_done as f64 / elapsed_secs) as u64;
    emit(
        tx,
        ProgressEvent {
            job_id: job_id.to_string(),
            operation: operation.to_string(),
            phase: "moving".to_string(),
            message: "Copia completada".to_string(),
            current_file: String::new(),
            files_done,
            total_files,
            bytes_done,
            total_bytes,
            percent: 96.0,
            speed_bps,
            finished: false,
            error: None,
        },
    );

    Ok(())
}

fn remove_path_best_effort(path: &Path, is_file: bool) {
    if !path.exists() {
        return;
    }
    let _ = if is_file {
        fs::remove_file(path)
    } else {
        fs::remove_dir_all(path)
    };
}

/// Flujo completo para crear un enlace soportando las 3 estrategias seleccionables por el usuario
/// y garantizando rollback limpio si cualquier paso falla.
pub fn execute_create_link(
    job_id: String,
    source_path_str: String,
    target_drive: String,
    link_type: LinkType,
    strategy: MoveStrategy,
    kill_pids: Vec<u32>,
    tx: broadcast::Sender<ProgressEvent>,
) {
    let mut closed_processes: Vec<ClosedProcessInfo> = Vec::new();
    let mut run = || -> Result<LinkEntry, String> {
        let source = PathBuf::from(source_path_str.trim());
        let drive = normalize_drive(&target_drive);

        if link_type == LinkType::D && !is_elevated() {
            return Err("El modo Enlace simbólico (/D) requiere ejecutar MkLink Manager como Administrador.".to_string());
        }
        if drive.eq_ignore_ascii_case("C:") && !is_elevated() {
            return Err("Mover archivos hacia la unidad C: (C:\\mklink) requiere ejecutar MkLink Manager como Administrador.".to_string());
        }
        if is_protected_system_path(&source_path_str) && !is_elevated() {
            return Err("La ruta origen está en una carpeta protegida del sistema en C:. Ejecuta MkLink Manager como Administrador para moverla.".to_string());
        }

        if !source.exists() {
            return Err(format!("La ruta origen no existe: {}", source.display()));
        }
        if is_reparse_point(&source) {
            return Err("La ruta origen ya es un enlace simbólico o unión de directorios.".to_string());
        }

        let is_file = source.is_file();
        if link_type.is_file_link() && !is_file {
            return Err("El enlace duro (/H) solo aplica a archivos individuales, no a carpetas.".to_string());
        }
        if !link_type.is_file_link() && is_file {
            return Err(format!(
                "El modo {} es para carpetas. Para archivos individuales selecciona Enlace duro (/H).",
                link_type.as_flag()
            ));
        }

        if let Some(src_drive) = extract_drive_letter(&source_path_str) {
            if link_type == LinkType::H && !src_drive.eq_ignore_ascii_case(&drive) {
                return Err(format!(
                    "Windows solo permite enlaces duros (/H) dentro de la misma unidad NTFS (origen en {}, destino en {}). Selecciona {} o usa /J para carpetas entre unidades.",
                    src_drive, drive, src_drive
                ));
            }
        }

        let base_name = source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "No se pudo determinar el nombre de la carpeta/archivo origen.".to_string())?
            .to_string();

        // Validar destino antes de tocar el origen (evita crear carpetas `_2` por restos no registrados)
        let target = resolve_target_path(&drive, &base_name)?;

        // 1. Cerrar procesos aprobados inicialmente
        if !kill_pids.is_empty() {
            emit(
                &tx,
                ProgressEvent {
                    job_id: job_id.clone(),
                    operation: "create".to_string(),
                    phase: "closing_processes".to_string(),
                    message: format!("Cerrando {} proceso(s) autorizados...", kill_pids.len()),
                    current_file: String::new(),
                    files_done: 0,
                    total_files: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 2.0,
                    speed_bps: 0,
                    finished: false,
                    error: None,
                },
            );
            closed_processes.extend(terminate_processes(&kill_pids)?);
        }

        // 2. Escanear tamaño y verificar espacio libre
        emit(
            &tx,
            ProgressEvent {
                job_id: job_id.clone(),
                operation: "create".to_string(),
                phase: "scanning".to_string(),
                message: "Analizando archivos y calculando tamaño...".to_string(),
                current_file: source.to_string_lossy().to_string(),
                files_done: 0,
                total_files: 0,
                bytes_done: 0,
                total_bytes: 0,
                percent: 5.0,
                speed_bps: 0,
                finished: false,
                error: None,
            },
        );

        let (total_files, total_bytes) = scan_size(&source)?;
        let drive_root = format!("{}\\", drive);
        if let Some(free) = get_free_space(&drive_root) {
            let required = total_bytes.saturating_add(16 * 1024 * 1024);
            if free < required {
                return Err(format!(
                    "Espacio insuficiente en {}. Se requieren {:.2} MB libres y solo hay {:.2} MB disponibles.",
                    drive,
                    required as f64 / (1024.0 * 1024.0),
                    free as f64 / (1024.0 * 1024.0)
                ));
            }
        }

        let mklink_root = mklink_root_dir(&drive);
        fs::create_dir_all(&mklink_root)
            .map_err(|e| format!("No se pudo crear {}: {}", mklink_root.display(), e))?;

        let short_id = &uuid::Uuid::new_v4().to_string()[..8];
        let staging_source = PathBuf::from(format!("{}.__mklink_tmp_{}", source.display(), short_id));

        // 3. Ejecutar la estrategia elegida por el usuario
        match strategy {
            MoveStrategy::Isolate => {
                // MODO 1: Aislamiento estricto antes de copiar
                if let Err(e) = fs::rename(&source, &staging_source) {
                    return Err(format!(
                        "No se pudo aislar la carpeta origen ({}). Prueba el modo 'Solo lectura' o 'Detener procesos antes del enlace'.",
                        e
                    ));
                }
                let path_guard = SourcePathGuard::acquire(&source);

                if let Err(err) = copy_with_progress(
                    &staging_source,
                    &target,
                    total_files,
                    total_bytes,
                    &job_id,
                    "create",
                    "Moviendo archivos (ruta origen aislada)...",
                    &tx,
                ) {
                    remove_path_best_effort(&target, is_file);
                    drop(path_guard);
                    let _ = fs::rename(&staging_source, &source);
                    return Err(format!("{} (Rollback aplicado: origen restaurado y destino limpio).", err));
                }

                emit(
                    &tx,
                    ProgressEvent {
                        job_id: job_id.clone(),
                        operation: "create".to_string(),
                        phase: "linking".to_string(),
                        message: format!("Creando enlace {} con mklink...", link_type.as_flag()),
                        current_file: target.to_string_lossy().to_string(),
                        files_done: total_files,
                        total_files,
                        bytes_done: total_bytes,
                        total_bytes,
                        percent: 97.0,
                        speed_bps: 0,
                        finished: false,
                        error: None,
                    },
                );

                if let Some(guard) = path_guard {
                    guard.release();
                }

                if let Err(err) = run_mklink(link_type, &source, &target) {
                    remove_path_best_effort(&target, is_file);
                    let _ = fs::rename(&staging_source, &source);
                    return Err(err);
                }

                remove_path_best_effort(&staging_source, is_file);
            }

            MoveStrategy::ReadOnly => {
                // MODO 2: Solo lectura durante la copia para evitar escritura
                emit(
                    &tx,
                    ProgressEvent {
                        job_id: job_id.clone(),
                        operation: "create".to_string(),
                        phase: "scanning".to_string(),
                        message: "Activando solo lectura en carpeta origen para evitar escritura...".to_string(),
                        current_file: source.to_string_lossy().to_string(),
                        files_done: 0,
                        total_files,
                        bytes_done: 0,
                        total_bytes,
                        percent: 7.0,
                        speed_bps: 0,
                        finished: false,
                        error: None,
                    },
                );

                let modified_files = set_tree_readonly(&source);

                if let Err(err) = copy_with_progress(
                    &source,
                    &target,
                    total_files,
                    total_bytes,
                    &job_id,
                    "create",
                    "Copiando archivos (origen en solo lectura)...",
                    &tx,
                ) {
                    restore_writable(&modified_files);
                    remove_path_best_effort(&target, is_file);
                    return Err(format!(
                        "{} (Se restauró el permiso de escritura en origen y se limpió el destino).",
                        err
                    ));
                }

                // Quitar solo lectura temporal tanto en destino como en origen para poder reemplazar
                restore_writable_in_target(&source, &target, &modified_files);
                restore_writable(&modified_files);

                emit(
                    &tx,
                    ProgressEvent {
                        job_id: job_id.clone(),
                        operation: "create".to_string(),
                        phase: "closing_processes".to_string(),
                        message: "Cerrando procesos activos y creando enlace...".to_string(),
                        current_file: source.to_string_lossy().to_string(),
                        files_done: total_files,
                        total_files,
                        bytes_done: total_bytes,
                        total_bytes,
                        percent: 97.0,
                        speed_bps: 0,
                        finished: false,
                        error: None,
                    },
                );

                closed_processes.extend(close_locking_before_link(&source, &kill_pids));

                if let Err(e) = fs::rename(&source, &staging_source) {
                    remove_path_best_effort(&target, is_file);
                    return Err(format!(
                        "No se pudo liberar la carpeta origen tras la copia ({}). Destino limpiado.",
                        e
                    ));
                }

                if let Err(err) = run_mklink(link_type, &source, &target) {
                    remove_path_best_effort(&target, is_file);
                    let _ = fs::rename(&staging_source, &source);
                    return Err(err);
                }

                remove_path_best_effort(&staging_source, is_file);
            }

            MoveStrategy::CloseBeforeLink => {
                // MODO 3: Copiar primero, cerrar procesos justo antes del enlace,
                // verificar que la ruta origen queda vacía/libre y ejecutar mklink en una fracción de segundo
                if let Err(err) = copy_with_progress(
                    &source,
                    &target,
                    total_files,
                    total_bytes,
                    &job_id,
                    "create",
                    "Copiando archivos a la unidad destino...",
                    &tx,
                ) {
                    remove_path_best_effort(&target, is_file);
                    return Err(format!("{} (Se limpió la copia parcial en destino).", err));
                }

                emit(
                    &tx,
                    ProgressEvent {
                        job_id: job_id.clone(),
                        operation: "create".to_string(),
                        phase: "closing_processes".to_string(),
                        message: "Deteniendo procesos en uso justo antes del enlace...".to_string(),
                        current_file: source.to_string_lossy().to_string(),
                        files_done: total_files,
                        total_files,
                        bytes_done: total_bytes,
                        total_bytes,
                        percent: 97.0,
                        speed_bps: 0,
                        finished: false,
                        error: None,
                    },
                );

                // 1) Cerrar procesos que estén usando la carpeta justo antes del enlace
                closed_processes.extend(close_locking_before_link(&source, &kill_pids));

                // 2) Mover atómicamente el origen a respaldo temporal (libera y vacía la ruta en <1ms)
                if let Err(e) = fs::rename(&source, &staging_source) {
                    // Segundo intento rápido tras cerrar procesos rezagados
                    closed_processes.extend(close_locking_before_link(&source, &kill_pids));
                    if let Err(e2) = fs::rename(&source, &staging_source) {
                        remove_path_best_effort(&target, is_file);
                        return Err(format!(
                            "Un proceso impidió liberar la carpeta origen justo antes del enlace ({} / {}). Se limpió el destino y tus datos originales siguen intactos.",
                            e, e2
                        ));
                    }
                }

                // 3) Comprobar explícitamente que la ruta origen está libre/vacía antes de mklink
                if source.exists() {
                    let _ = fs::rename(&staging_source, &source);
                    remove_path_best_effort(&target, is_file);
                    return Err("La ruta origen volvió a ocuparse antes de crear el enlace. Rollback aplicado.".to_string());
                }

                // 4) Crear el enlace en una fracción de segundo
                emit(
                    &tx,
                    ProgressEvent {
                        job_id: job_id.clone(),
                        operation: "create".to_string(),
                        phase: "linking".to_string(),
                        message: format!("Ruta libre comprobada. Creando enlace {} al instante...", link_type.as_flag()),
                        current_file: target.to_string_lossy().to_string(),
                        files_done: total_files,
                        total_files,
                        bytes_done: total_bytes,
                        total_bytes,
                        percent: 98.0,
                        speed_bps: 0,
                        finished: false,
                        error: None,
                    },
                );

                if let Err(err) = run_mklink(link_type, &source, &target) {
                    remove_path_best_effort(&target, is_file);
                    let _ = fs::rename(&staging_source, &source);
                    return Err(err);
                }

                remove_path_best_effort(&staging_source, is_file);
            }
        }

        // 4. Registrar en <DRIVE>:\mklink\mklink.json
        emit(
            &tx,
            ProgressEvent {
                job_id: job_id.clone(),
                operation: "create".to_string(),
                phase: "manifest".to_string(),
                message: format!("Registrando enlace en {}\\mklink\\mklink.json...", drive),
                current_file: String::new(),
                files_done: total_files,
                total_files,
                bytes_done: total_bytes,
                total_bytes,
                percent: 99.0,
                speed_bps: 0,
                finished: false,
                error: None,
            },
        );

        let entry = LinkEntry {
            id: uuid::Uuid::new_v4().to_string(),
            name: base_name,
            source_path: source.to_string_lossy().to_string(),
            target_path: target.to_string_lossy().to_string(),
            link_type,
            is_file,
            size_bytes: total_bytes,
            file_count: total_files,
            created_at: chrono::Utc::now().to_rfc3339(),
        };

        upsert_entry(&drive, entry.clone())?;
        Ok(entry)
    };

    let outcome = run();
    let relaunched = relaunch_closed_processes(&closed_processes);
    let relaunch_note = if relaunched > 0 {
        format!(" Se reabrieron {} proceso(s).", relaunched)
    } else {
        String::new()
    };

    match outcome {
        Ok(entry) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "create".to_string(),
                    phase: "done".to_string(),
                    message: format!(
                        "Enlace {} creado correctamente: {} → {}.{}",
                        entry.link_type.as_flag(),
                        entry.source_path,
                        entry.target_path,
                        relaunch_note
                    ),
                    current_file: String::new(),
                    files_done: entry.file_count,
                    total_files: entry.file_count,
                    bytes_done: entry.size_bytes,
                    total_bytes: entry.size_bytes,
                    percent: 100.0,
                    speed_bps: 0,
                    finished: true,
                    error: None,
                },
            );
        }
        Err(err) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "create".to_string(),
                    phase: "error".to_string(),
                    message: "Error al crear el enlace".to_string(),
                    current_file: String::new(),
                    files_done: 0,
                    total_files: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 0.0,
                    speed_bps: 0,
                    finished: true,
                    error: Some(format!("{}{}", err, relaunch_note)),
                },
            );
        }
    }
}

/// Flujo completo para deshacer un enlace (operación inversa) con rollback seguro.
pub fn execute_undo_link(
    job_id: String,
    drive: String,
    entry_id: String,
    kill_pids: Vec<u32>,
    tx: broadcast::Sender<ProgressEvent>,
) {
    let mut closed_processes: Vec<ClosedProcessInfo> = Vec::new();
    let mut run = || -> Result<LinkEntry, String> {
        let clean_drive = normalize_drive(&drive);
        let manifest = read_manifest(&clean_drive)?
            .ok_or_else(|| format!("No existe manifest en {}\\mklink\\mklink.json", clean_drive))?;
        let entry = manifest
            .entries
            .into_iter()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| "No se encontró la entrada solicitada en el manifest.".to_string())?;

        let source = PathBuf::from(&entry.source_path);
        let target = PathBuf::from(&entry.target_path);

        if is_protected_system_path(&entry.source_path) && !is_elevated() {
            return Err("Restaurar archivos hacia una ruta protegida del sistema en C: requiere ejecutar MkLink Manager como Administrador.".to_string());
        }

        if !target.exists() {
            return Err(format!(
                "No se encontró la carpeta/archivo de respaldo en {}. No es seguro deshacer.",
                target.display()
            ));
        }

        // 1. Cerrar procesos autorizados
        if !kill_pids.is_empty() {
            emit(
                &tx,
                ProgressEvent {
                    job_id: job_id.clone(),
                    operation: "undo".to_string(),
                    phase: "closing_processes".to_string(),
                    message: format!("Cerrando {} proceso(s) autorizados...", kill_pids.len()),
                    current_file: String::new(),
                    files_done: 0,
                    total_files: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 3.0,
                    speed_bps: 0,
                    finished: false,
                    error: None,
                },
            );
            closed_processes.extend(terminate_processes(&kill_pids)?);
        }

        // 2. Escanear tamaño en destino y comprobar espacio libre en la unidad origen
        emit(
            &tx,
            ProgressEvent {
                job_id: job_id.clone(),
                operation: "undo".to_string(),
                phase: "scanning".to_string(),
                message: "Calculando tamaño de los archivos a restaurar...".to_string(),
                current_file: target.to_string_lossy().to_string(),
                files_done: 0,
                total_files: 0,
                bytes_done: 0,
                total_bytes: 0,
                percent: 6.0,
                speed_bps: 0,
                finished: false,
                error: None,
            },
        );

        let (total_files, total_bytes) = scan_size(&target)?;
        if let Some(src_drive) = extract_drive_letter(&entry.source_path) {
            if let Some(free) = get_free_space(&format!("{}\\", src_drive)) {
                let required = total_bytes.saturating_add(16 * 1024 * 1024);
                if free < required {
                    return Err(format!(
                        "Espacio insuficiente en {} para devolver los archivos ({:.2} MB requeridos, {:.2} MB libres).",
                        src_drive,
                        required as f64 / (1024.0 * 1024.0),
                        free as f64 / (1024.0 * 1024.0)
                    ));
                }
            }
        }

        // 3. Copiar a carpeta temporal junto al origen antes de quitar el enlace
        if let Some(parent) = source.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("No se pudo crear carpeta padre {}: {}", parent.display(), e))?;
        }

        let short_id = &uuid::Uuid::new_v4().to_string()[..8];
        let staging_restore = PathBuf::from(format!("{}.__mklink_restore_{}", source.display(), short_id));

        if let Err(err) = copy_with_progress(
            &target,
            &staging_restore,
            total_files,
            total_bytes,
            &job_id,
            "undo",
            "Restaurando archivos a la unidad original...",
            &tx,
        ) {
            remove_path_best_effort(&staging_restore, entry.is_file);
            return Err(format!("Error devolviendo archivos (enlace intacto): {}", err));
        }

        // 4. Cerrar procesos justo antes del intercambio, quitar enlace y renombrar al instante
        closed_processes.extend(close_locking_before_link(&source, &kill_pids));

        if entry.is_file {
            if source.exists() {
                fs::remove_file(&source).map_err(|e| {
                    remove_path_best_effort(&staging_restore, entry.is_file);
                    format!("No se pudo quitar el enlace duro {}: {}", source.display(), e)
                })?;
            }
        } else if is_reparse_point(&source) {
            fs::remove_dir(&source).map_err(|e| {
                remove_path_best_effort(&staging_restore, entry.is_file);
                format!("No se pudo quitar el enlace {}: {}", source.display(), e)
            })?;
        } else if source.exists() {
            remove_path_best_effort(&staging_restore, entry.is_file);
            return Err(format!(
                "{} ya es una carpeta normal y no un enlace. Por seguridad se detuvo la operación.",
                source.display()
            ));
        }

        if let Err(e) = fs::rename(&staging_restore, &source) {
            remove_path_best_effort(&staging_restore, entry.is_file);
            let _ = run_mklink(entry.link_type, &source, &target);
            return Err(format!("No se pudo finalizar la restauración en origen (enlace restaurado): {}", e));
        }

        // 5. Limpiar destino en <DRIVE>:\mklink y eliminar del manifest
        emit(
            &tx,
            ProgressEvent {
                job_id: job_id.clone(),
                operation: "undo".to_string(),
                phase: "manifest".to_string(),
                message: "Limpiando respaldo y actualizando manifest...".to_string(),
                current_file: String::new(),
                files_done: total_files,
                total_files,
                bytes_done: total_bytes,
                total_bytes,
                percent: 98.0,
                speed_bps: 0,
                finished: false,
                error: None,
            },
        );

        remove_path_best_effort(&target, entry.is_file);
        remove_entry(&clean_drive, &entry.id)?;

        Ok(entry)
    };

    let outcome = run();
    let relaunched = relaunch_closed_processes(&closed_processes);
    let relaunch_note = if relaunched > 0 {
        format!(" Se reabrieron {} proceso(s).", relaunched)
    } else {
        String::new()
    };

    match outcome {
        Ok(entry) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "undo".to_string(),
                    phase: "done".to_string(),
                    message: format!(
                        "Enlace deshecho correctamente. Datos restaurados en {}.{}",
                        entry.source_path,
                        relaunch_note
                    ),
                    current_file: String::new(),
                    files_done: entry.file_count,
                    total_files: entry.file_count,
                    bytes_done: entry.size_bytes,
                    total_bytes: entry.size_bytes,
                    percent: 100.0,
                    speed_bps: 0,
                    finished: true,
                    error: None,
                },
            );
        }
        Err(err) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "undo".to_string(),
                    phase: "error".to_string(),
                    message: "Error al deshacer el enlace".to_string(),
                    current_file: String::new(),
                    files_done: 0,
                    total_files: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 0.0,
                    speed_bps: 0,
                    finished: true,
                    error: Some(format!("{}{}", err, relaunch_note)),
                },
            );
        }
    }
}

/// Recrea enlaces desde un `mklink.json` existente (ideal tras una instalación limpia de Windows).
pub fn execute_restore_links(
    job_id: String,
    drive: String,
    entry_ids: Vec<String>,
    backup_existing_conflicts: bool,
    kill_pids: Vec<u32>,
    tx: broadcast::Sender<ProgressEvent>,
) {
    let run = || -> Result<(usize, Vec<String>), String> {
        let clean_drive = normalize_drive(&drive);
        let manifest = read_manifest(&clean_drive)?
            .ok_or_else(|| format!("No existe manifest en {}\\mklink\\mklink.json", clean_drive))?;

        let closed_restore = if !kill_pids.is_empty() {
            terminate_processes(&kill_pids)?
        } else {
            Vec::new()
        };

        let selected: Vec<LinkEntry> = manifest
            .entries
            .into_iter()
            .filter(|e| entry_ids.is_empty() || entry_ids.contains(&e.id))
            .collect();

        let total = selected.len() as u64;
        if total == 0 {
            return Err("No hay enlaces seleccionados para restaurar.".to_string());
        }

        let mut restored = 0usize;
        let mut warnings = Vec::new();

        for (idx, entry) in selected.iter().enumerate() {
            let source = PathBuf::from(&entry.source_path);
            let target = PathBuf::from(&entry.target_path);

            emit(
                &tx,
                ProgressEvent {
                    job_id: job_id.clone(),
                    operation: "restore".to_string(),
                    phase: "linking".to_string(),
                    message: format!("Recreando ({}/{}) {}...", idx + 1, total, entry.name),
                    current_file: entry.source_path.clone(),
                    files_done: idx as u64,
                    total_files: total,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: ((idx as f64 / total as f64) * 100.0).min(98.0),
                    speed_bps: 0,
                    finished: false,
                    error: None,
                },
            );

            if !target.exists() {
                warnings.push(format!("{}: destino faltante ({})", entry.name, target.display()));
                continue;
            }

            if !entry.is_file && is_reparse_point(&source) {
                restored += 1;
                continue;
            }

            if source.exists() {
                if backup_existing_conflicts {
                    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
                    let bak = PathBuf::from(format!("{}.bak_{}", source.display(), ts));
                    if let Err(e) = fs::rename(&source, &bak) {
                        warnings.push(format!(
                            "{}: no se pudo respaldar carpeta existente ({})",
                            entry.name, e
                        ));
                        continue;
                    }
                } else {
                    warnings.push(format!(
                        "{}: ya existe una carpeta/archivo en {} (activa la opción de respaldo para reemplazar)",
                        entry.name,
                        source.display()
                    ));
                    continue;
                }
            }

            if let Some(parent) = source.parent() {
                if let Err(e) = fs::create_dir_all(parent) {
                    warnings.push(format!(
                        "{}: no se pudo crear directorio padre ({})",
                        entry.name, e
                    ));
                    continue;
                }
            }

            match run_mklink(entry.link_type, &source, &target) {
                Ok(()) => restored += 1,
                Err(e) => warnings.push(format!("{}: {}", entry.name, e)),
            }
        }

        let _ = relaunch_closed_processes(&closed_restore);
        Ok((restored, warnings))
    };

    match run() {
        Ok((restored, warnings)) => {
            let msg = if warnings.is_empty() {
                format!("Se recrearon {} enlace(s) correctamente.", restored)
            } else {
                format!(
                    "Se recrearon {} enlace(s). Avisos: {}",
                    restored,
                    warnings.join(" | ")
                )
            };
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "restore".to_string(),
                    phase: "done".to_string(),
                    message: msg,
                    current_file: String::new(),
                    files_done: restored as u64,
                    total_files: restored as u64,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 100.0,
                    speed_bps: 0,
                    finished: true,
                    error: None,
                },
            );
        }
        Err(err) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "restore".to_string(),
                    phase: "error".to_string(),
                    message: "Error al recrear los enlaces".to_string(),
                    current_file: String::new(),
                    files_done: 0,
                    total_files: 0,
                    bytes_done: 0,
                    total_bytes: 0,
                    percent: 0.0,
                    speed_bps: 0,
                    finished: true,
                    error: Some(err),
                },
            );
        }
    }
}
