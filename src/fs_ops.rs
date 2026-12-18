use crate::drives::{extract_drive_letter, get_free_space, is_elevated};
use crate::manifest::{
    is_reparse_point, mklink_root_dir, normalize_drive, read_manifest, remove_entry,
    resolve_target_path, upsert_entry,
};
use crate::models::{LinkEntry, LinkType, PendingJob, ProgressEvent};
use crate::processes::{
    find_locking_processes, relaunch_closed_processes, terminate_processes, ClosedProcessInfo,
};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use walkdir::WalkDir;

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

/// Cierra procesos no críticos que sigan usando `source` justo antes de vaciar/reemplazar y enlazar.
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

fn make_progress(
    job_id: &str,
    operation: &str,
    phase: &str,
    message: String,
    current_file: String,
    files_done: u64,
    total_files: u64,
    bytes_done: u64,
    total_bytes: u64,
    percent: f64,
    speed_bps: u64,
    finished: bool,
    error: Option<String>,
) -> ProgressEvent {
    ProgressEvent {
        job_id: job_id.to_string(),
        operation: operation.to_string(),
        phase: phase.to_string(),
        message,
        current_file,
        files_done,
        total_files,
        bytes_done,
        total_bytes,
        percent,
        speed_bps,
        finished,
        error,
        needs_reboot: false,
        pending_candidate: None,
    }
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

fn is_sharing_violation(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32) | Some(33))
}

/// Copia recursivamente en bloques de 256 KB reportando progreso real por SSE.
/// Cuando `tolerate_locked` es `true`, si un archivo está bloqueado por otro proceso (`os error 32/33`),
/// lo registra en la lista de bloqueados y continúa copiando el resto de los gigabytes para poder
/// terminar en segundos al reiniciar Windows.
fn copy_with_progress(
    src: &Path,
    dst: &Path,
    total_files: u64,
    total_bytes: u64,
    job_id: &str,
    operation: &str,
    status_label: &str,
    tolerate_locked: bool,
    tx: &broadcast::Sender<ProgressEvent>,
) -> Result<Vec<PathBuf>, String> {
    let start = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let mut files_done = 0u64;
    let mut bytes_done = 0u64;
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut locked_files: Vec<PathBuf> = Vec::new();

    let copy_single_file = |from: &Path,
                            to: &Path,
                            files_done: &mut u64,
                            bytes_done: &mut u64,
                            last_emit: &mut Instant,
                            buf: &mut [u8],
                            locked_files: &mut Vec<PathBuf>|
     -> Result<(), String> {
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("No se pudo crear carpeta destino {}: {}", parent.display(), e)
            })?;
        }

        let mut reader = match File::open(from) {
            Ok(f) => f,
            Err(e) if tolerate_locked && is_sharing_violation(&e) => {
                locked_files.push(from.to_path_buf());
                *files_done += 1;
                return Ok(());
            }
            Err(e) => {
                return Err(format!(
                    "No se pudo abrir archivo origen {}: {}",
                    from.display(),
                    e
                ));
            }
        };

        let mut writer = File::create(to)
            .map_err(|e| format!("No se pudo crear archivo destino {}: {}", to.display(), e))?;

        let current_label = from
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| from.to_string_lossy().to_string());

        loop {
            let n = match reader.read(buf) {
                Ok(n) => n,
                Err(e) if tolerate_locked && is_sharing_violation(&e) => {
                    drop(writer);
                    let _ = fs::remove_file(to);
                    locked_files.push(from.to_path_buf());
                    *files_done += 1;
                    return Ok(());
                }
                Err(e) => {
                    return Err(format!("Error leyendo {}: {}", from.display(), e));
                }
            };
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
                    make_progress(
                        job_id,
                        operation,
                        "moving",
                        status_label.to_string(),
                        current_label.clone(),
                        *files_done,
                        total_files,
                        *bytes_done,
                        total_bytes,
                        percent,
                        speed_bps,
                        false,
                        None,
                    ),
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
        copy_single_file(
            src,
            dst,
            &mut files_done,
            &mut bytes_done,
            &mut last_emit,
            &mut buf,
            &mut locked_files,
        )?;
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
                    &mut locked_files,
                )?;
            }
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64().max(0.05);
    let speed_bps = (bytes_done as f64 / elapsed_secs) as u64;
    emit(
        tx,
        make_progress(
            job_id,
            operation,
            "moving",
            "Copia principal completada".to_string(),
            String::new(),
            files_done,
            total_files,
            bytes_done,
            total_bytes,
            96.0,
            speed_bps,
            false,
            None,
        ),
    );

    Ok(locked_files)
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

enum CreateOutcome {
    Done(LinkEntry),
    NeedsReboot {
        candidate: PendingJob,
        reason: String,
    },
}

/// Flujo único a prueba de fallos para crear enlaces:
/// 1) Valida permisos, destino y espacio libre.
/// 2) Cierra procesos aprobados (y los reabre automáticamente al terminar).
/// 3) Copia todo el volumen pesado (99.9%) hacia `X:\mklink\<Nombre>` tolerando archivos bloqueados (`os error 32`).
/// 4) Si todos los archivos se copiaron y logra liberar el origen al instante -> crea el enlace de inmediato.
/// 5) Si algún proceso/driver sigue bloqueando la carpeta -> conserva la copia ya hecha y ofrece
///    «Aplicar en el próximo reinicio» (RunOnce con sincronización delta en segundos) o «Cancelar y limpiar».
pub fn execute_create_link(
    job_id: String,
    source_path_str: String,
    target_drive: String,
    link_type: LinkType,
    kill_pids: Vec<u32>,
    tx: broadcast::Sender<ProgressEvent>,
) {
    let mut closed_processes: Vec<ClosedProcessInfo> = Vec::new();
    let mut run = || -> Result<CreateOutcome, String> {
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

        let target = resolve_target_path(&drive, &base_name)?;

        // 1. Cerrar procesos aprobados inicialmente
        if !kill_pids.is_empty() {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "create",
                    "closing_processes",
                    format!("Cerrando {} proceso(s) autorizados...", kill_pids.len()),
                    String::new(),
                    0,
                    0,
                    0,
                    0,
                    2.0,
                    0,
                    false,
                    None,
                ),
            );
            closed_processes.extend(terminate_processes(&kill_pids)?);
        }

        // 2. Escanear tamaño y verificar espacio libre
        emit(
            &tx,
            make_progress(
                &job_id,
                "create",
                "scanning",
                "Analizando archivos y calculando espacio...".to_string(),
                source.to_string_lossy().to_string(),
                0,
                0,
                0,
                0,
                5.0,
                0,
                false,
                None,
            ),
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

        // 3. Copia tolerante: transfiere el 99.9% de los archivos sin tirar el progreso si alguno está en uso
        let locked_files = match copy_with_progress(
            &source,
            &target,
            total_files,
            total_bytes,
            &job_id,
            "create",
            "Copiando archivos a la unidad destino...",
            true,
            &tx,
        ) {
            Ok(locked) => locked,
            Err(err) => {
                remove_path_best_effort(&target, is_file);
                return Err(format!("{} (Se limpió la copia parcial en destino).", err));
            }
        };

        let make_candidate = |locked_count: u64| PendingJob {
            id: uuid::Uuid::new_v4().to_string(),
            name: base_name.clone(),
            source_path: source.to_string_lossy().to_string(),
            target_path: target.to_string_lossy().to_string(),
            drive: drive.clone(),
            link_type,
            is_file,
            locked_files_count: locked_count,
            total_bytes,
            total_files,
            created_at: chrono::Utc::now().to_rfc3339(),
            safe_mode: false,
        };

        // Si hubo archivos bloqueados durante la copia, ofrecer finalizar en el próximo reinicio
        // conservando toda la copia pesada ya hecha en destino.
        if !locked_files.is_empty() {
            let count = locked_files.len() as u64;
            return Ok(CreateOutcome::NeedsReboot {
                candidate: make_candidate(count),
                reason: format!(
                    "Se copiaron los archivos disponibles a {}, pero {} archivo(s) siguen bloqueados por un proceso o driver del sistema. Puedes finalizar el enlace automáticamente en el próximo reinicio en cuestión de segundos.",
                    target.display(),
                    count
                ),
            });
        }

        // 4. Intentar intercambio en vivo: cerrar procesos rezagados -> renombrar -> mklink
        emit(
            &tx,
            make_progress(
                &job_id,
                "create",
                "closing_processes",
                "Cerrando procesos activos e intentando enlace en vivo...".to_string(),
                source.to_string_lossy().to_string(),
                total_files,
                total_files,
                total_bytes,
                total_bytes,
                97.0,
                0,
                false,
                None,
            ),
        );

        closed_processes.extend(close_locking_before_link(&source, &kill_pids));

        let short_id = &uuid::Uuid::new_v4().to_string()[..8];
        let staging_source = PathBuf::from(format!("{}.__mklink_tmp_{}", source.display(), short_id));

        if fs::rename(&source, &staging_source).is_err() {
            // Reintento rápido tras cerrar procesos rezagados
            closed_processes.extend(close_locking_before_link(&source, &kill_pids));
            if fs::rename(&source, &staging_source).is_err() {
                // La carpeta sigue retenida por Windows/driver: ofrecer finalizar al reiniciar
                // conservando el 100% ya copiado en destino.
                return Ok(CreateOutcome::NeedsReboot {
                    candidate: make_candidate(0),
                    reason: format!(
                        "Todos los datos ya se copiaron a {}, pero un proceso o driver mantiene abierta la carpeta origen. Puedes aplicar el enlace automáticamente al reiniciar Windows en menos de un segundo.",
                        target.display()
                    ),
                });
            }
        }

        emit(
            &tx,
            make_progress(
                &job_id,
                "create",
                "linking",
                format!("Creando enlace {} con mklink...", link_type.as_flag()),
                target.to_string_lossy().to_string(),
                total_files,
                total_files,
                total_bytes,
                total_bytes,
                98.0,
                0,
                false,
                None,
            ),
        );

        if let Err(err) = run_mklink(link_type, &source, &target) {
            remove_path_best_effort(&target, is_file);
            let _ = fs::rename(&staging_source, &source);
            return Err(err);
        }

        remove_path_best_effort(&staging_source, is_file);

        // 5. Registrar en <DRIVE>:\mklink\mklink.json
        emit(
            &tx,
            make_progress(
                &job_id,
                "create",
                "manifest",
                format!("Registrando enlace en {}\\mklink\\mklink.json...", drive),
                String::new(),
                total_files,
                total_files,
                total_bytes,
                total_bytes,
                99.0,
                0,
                false,
                None,
            ),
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
        Ok(CreateOutcome::Done(entry))
    };

    let outcome = run();
    let relaunched = relaunch_closed_processes(&closed_processes);
    let relaunch_note = if relaunched > 0 {
        format!(" Se reabrieron {} proceso(s).", relaunched)
    } else {
        String::new()
    };

    match outcome {
        Ok(CreateOutcome::Done(entry)) => {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "create",
                    "done",
                    format!(
                        "Enlace {} creado correctamente: {} → {}.{}",
                        entry.link_type.as_flag(),
                        entry.source_path,
                        entry.target_path,
                        relaunch_note
                    ),
                    String::new(),
                    entry.file_count,
                    entry.file_count,
                    entry.size_bytes,
                    entry.size_bytes,
                    100.0,
                    0,
                    true,
                    None,
                ),
            );
        }
        Ok(CreateOutcome::NeedsReboot { candidate, reason }) => {
            emit(
                &tx,
                ProgressEvent {
                    job_id,
                    operation: "create".to_string(),
                    phase: "needs_reboot".to_string(),
                    message: format!("{}{}", reason, relaunch_note),
                    current_file: candidate.target_path.clone(),
                    files_done: candidate.total_files,
                    total_files: candidate.total_files,
                    bytes_done: candidate.total_bytes,
                    total_bytes: candidate.total_bytes,
                    percent: 98.0,
                    speed_bps: 0,
                    finished: true,
                    error: None,
                    needs_reboot: true,
                    pending_candidate: Some(candidate),
                },
            );
        }
        Err(err) => {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "create",
                    "error",
                    "Error al crear el enlace".to_string(),
                    String::new(),
                    0,
                    0,
                    0,
                    0,
                    0.0,
                    0,
                    true,
                    Some(format!("{}{}", err, relaunch_note)),
                ),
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

        if !kill_pids.is_empty() {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "undo",
                    "closing_processes",
                    format!("Cerrando {} proceso(s) autorizados...", kill_pids.len()),
                    String::new(),
                    0,
                    0,
                    0,
                    0,
                    3.0,
                    0,
                    false,
                    None,
                ),
            );
            closed_processes.extend(terminate_processes(&kill_pids)?);
        }

        emit(
            &tx,
            make_progress(
                &job_id,
                "undo",
                "scanning",
                "Calculando tamaño de los archivos a restaurar...".to_string(),
                target.to_string_lossy().to_string(),
                0,
                0,
                0,
                0,
                6.0,
                0,
                false,
                None,
            ),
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
            false,
            &tx,
        ) {
            remove_path_best_effort(&staging_restore, entry.is_file);
            return Err(format!("Error devolviendo archivos (enlace intacto): {}", err));
        }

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

        emit(
            &tx,
            make_progress(
                &job_id,
                "undo",
                "manifest",
                "Limpiando respaldo y actualizando manifest...".to_string(),
                String::new(),
                total_files,
                total_files,
                total_bytes,
                total_bytes,
                98.0,
                0,
                false,
                None,
            ),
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
                make_progress(
                    &job_id,
                    "undo",
                    "done",
                    format!(
                        "Enlace deshecho correctamente. Datos restaurados en {}.{}",
                        entry.source_path, relaunch_note
                    ),
                    String::new(),
                    entry.file_count,
                    entry.file_count,
                    entry.size_bytes,
                    entry.size_bytes,
                    100.0,
                    0,
                    true,
                    None,
                ),
            );
        }
        Err(err) => {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "undo",
                    "error",
                    "Error al deshacer el enlace".to_string(),
                    String::new(),
                    0,
                    0,
                    0,
                    0,
                    0.0,
                    0,
                    true,
                    Some(format!("{}{}", err, relaunch_note)),
                ),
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
            let _ = relaunch_closed_processes(&closed_restore);
            return Err("No hay enlaces seleccionados para restaurar.".to_string());
        }

        let mut restored = 0usize;
        let mut warnings = Vec::new();

        for (idx, entry) in selected.iter().enumerate() {
            let source = PathBuf::from(&entry.source_path);
            let target = PathBuf::from(&entry.target_path);

            emit(
                &tx,
                make_progress(
                    &job_id,
                    "restore",
                    "linking",
                    format!("Recreando ({}/{}) {}...", idx + 1, total, entry.name),
                    entry.source_path.clone(),
                    idx as u64,
                    total,
                    0,
                    0,
                    ((idx as f64 / total as f64) * 100.0).min(98.0),
                    0,
                    false,
                    None,
                ),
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
                make_progress(
                    &job_id,
                    "restore",
                    "done",
                    msg,
                    String::new(),
                    restored as u64,
                    restored as u64,
                    0,
                    0,
                    100.0,
                    0,
                    true,
                    None,
                ),
            );
        }
        Err(err) => {
            emit(
                &tx,
                make_progress(
                    &job_id,
                    "restore",
                    "error",
                    "Error al recrear los enlaces".to_string(),
                    String::new(),
                    0,
                    0,
                    0,
                    0,
                    0.0,
                    0,
                    true,
                    Some(err),
                ),
            );
        }
    }
}
