//! Gestión de tareas pendientes para ejecutar automáticamente al arrancar Windows
//! ANTES de iniciar sesión mediante una tarea programada única (`ONSTART` como `SYSTEM`)
//! que se autoelimina al terminar. Todo el estado se guarda en la raíz portable del ejecutable.

use crate::fs_ops::run_mklink;
use crate::manifest::{is_reparse_point, upsert_entry};
use crate::models::{LinkEntry, PendingJob, PendingReport};
use crate::processes::{find_locking_processes, terminate_processes};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use walkdir::WalkDir;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const BOOT_TASK_NAME: &str = "MkLinkManagerPendingBoot";

fn app_root_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn pending_jobs_path() -> PathBuf {
    app_root_dir().join("pending_jobs.json")
}

fn pending_report_path() -> PathBuf {
    app_root_dir().join("pending_report.json")
}

pub fn load_pending_jobs() -> Vec<PendingJob> {
    let path = pending_jobs_path();
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<PendingJob>>(&s).ok())
        .unwrap_or_default()
}

fn save_pending_jobs(jobs: &[PendingJob]) -> Result<(), String> {
    let path = pending_jobs_path();
    if jobs.is_empty() {
        let _ = fs::remove_file(&path);
        unregister_boot_task();
        return Ok(());
    }
    let json = serde_json::to_string_pretty(jobs)
        .map_err(|e| format!("Error serializando tareas pendientes: {}", e))?;
    fs::write(&path, json).map_err(|e| format!("Error guardando {}: {}", path.display(), e))?;
    register_boot_task()?;
    Ok(())
}

pub fn load_and_clear_report() -> Option<PendingReport> {
    let path = pending_report_path();
    if !path.exists() {
        return None;
    }
    let report = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<PendingReport>(&s).ok());
    let _ = fs::remove_file(&path);
    report
}

fn save_report(report: &PendingReport) {
    if let Ok(json) = serde_json::to_string_pretty(report) {
        let _ = fs::write(pending_report_path(), json);
    }
}

/// Registra una tarea programada única al arrancar Windows (`ONSTART`, `SYSTEM`, `HIGHEST`)
/// para ejecutar `mklink-manager.exe --apply-pending` ANTES de que inicies sesión.
fn register_boot_task() -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("No se pudo obtener la ruta del ejecutable: {}", e))?;
        let task_run = format!("\"{}\" --apply-pending", exe.display());

        let mut cmd = Command::new("schtasks");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args([
            "/Create",
            "/TN",
            BOOT_TASK_NAME,
            "/TR",
            &task_run,
            "/SC",
            "ONSTART",
            "/RU",
            "SYSTEM",
            "/RL",
            "HIGHEST",
            "/F",
        ]);

        let output = cmd
            .output()
            .map_err(|e| format!("No se pudo ejecutar schtasks.exe: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !err.is_empty() { err } else { out };
            return Err(format!(
                "No se pudo programar la tarea de arranque (requiere Administrador): {}",
                detail
            ));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Elimina la tarea programada de arranque para que no queden residuos en Windows.
fn unregister_boot_task() {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("schtasks");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.args(["/Delete", "/TN", BOOT_TASK_NAME, "/F"]);
        let _ = cmd.output();
    }
}

/// Programa una nueva tarea para aplicarse automáticamente al arrancar Windows (antes del login).
pub fn schedule_pending_job(job: PendingJob) -> Result<(), String> {
    let mut jobs = load_pending_jobs();
    jobs.retain(|j| !j.source_path.eq_ignore_ascii_case(&job.source_path));
    jobs.push(job);
    save_pending_jobs(&jobs)
}

/// Cancela una tarea pendiente, elimina la tarea de arranque y borra la copia en `X:\mklink\<Nombre>`.
pub fn cancel_pending_job(job_id: &str) -> Result<(), String> {
    let mut jobs = load_pending_jobs();
    if let Some(pos) = jobs.iter().position(|j| j.id == job_id) {
        let removed = jobs.remove(pos);
        let target = Path::new(&removed.target_path);
        if target.exists() {
            let _ = if removed.is_file {
                fs::remove_file(target)
            } else {
                fs::remove_dir_all(target)
            };
        }
    }
    save_pending_jobs(&jobs)
}

/// Descarta una copia parcial sin haberla programado para reinicio.
pub fn discard_target_copy(target_path: &str, is_file: bool) {
    let target = Path::new(target_path);
    if target.exists() {
        let _ = if is_file {
            fs::remove_file(target)
        } else {
            fs::remove_dir_all(target)
        };
    }
}

/// Sincronización incremental (delta): solo copia archivos que falten o cuyo tamaño/fecha haya cambiado,
/// evitando volver a copiar decenas de GB que ya fueron transferidos antes del reinicio.
fn sync_delta(src: &Path, dst: &Path) -> Result<(u64, u64), String> {
    if src.is_file() {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let src_meta = fs::metadata(src).map_err(|e| e.to_string())?;
        let needs_copy = match fs::metadata(dst) {
            Ok(dst_meta) => !same_file_meta(&src_meta, &dst_meta),
            Err(_) => true,
        };
        if needs_copy {
            fs::copy(src, dst).map_err(|e| format!("Error copiando {}: {}", src.display(), e))?;
        }
        return Ok((1, src_meta.len()));
    }

    fs::create_dir_all(dst).map_err(|e| format!("Error creando {}: {}", dst.display(), e))?;

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    for entry in WalkDir::new(src).into_iter().filter_map(|e| e.ok()) {
        let rel = match entry.path().strip_prefix(src) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let dest_path = dst.join(rel);

        if entry.file_type().is_dir() {
            let _ = fs::create_dir_all(&dest_path);
        } else if entry.file_type().is_file() {
            let src_meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            total_files += 1;
            total_bytes = total_bytes.saturating_add(src_meta.len());

            let needs_copy = match fs::metadata(&dest_path) {
                Ok(dst_meta) => !same_file_meta(&src_meta, &dst_meta),
                Err(_) => true,
            };

            if needs_copy {
                if let Some(parent) = dest_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if fs::copy(entry.path(), &dest_path).is_err() {
                    std::thread::sleep(Duration::from_millis(250));
                    let _ = fs::copy(entry.path(), &dest_path);
                }
            }
        }
    }

    Ok((total_files, total_bytes))
}

fn same_file_meta(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    if a.len() != b.len() {
        return false;
    }
    match (a.modified(), b.modified()) {
        (Ok(ta), Ok(tb)) => {
            let diff = ta.duration_since(tb).or_else(|_| tb.duration_since(ta));
            diff.map(|d| d <= Duration::from_secs(2)).unwrap_or(false)
        }
        _ => true,
    }
}

/// Ejecutado al arrancar Windows como `SYSTEM` (`ONSTART`, antes del inicio de sesión)
/// SIN abrir WebView2 ni GPU. Se autoelimina de las tareas programadas al terminar.
pub fn execute_pending_jobs_headless() {
    let jobs = load_pending_jobs();
    if jobs.is_empty() {
        unregister_boot_task();
        return;
    }

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();

    for job in jobs {
        match apply_single_pending_job(&job) {
            Ok(()) => succeeded.push(format!("{} → {}", job.source_path, job.target_path)),
            Err(err) => failed.push(format!("{}: {}", job.name, err)),
        }
    }

    // Limpiar cola y autoeliminar tarea programada ONSTART
    let _ = save_pending_jobs(&[]);
    save_report(&PendingReport {
        executed_at: chrono::Utc::now().to_rfc3339(),
        succeeded,
        failed,
    });
}

fn apply_single_pending_job(job: &PendingJob) -> Result<(), String> {
    let source = PathBuf::from(&job.source_path);
    let target = PathBuf::from(&job.target_path);

    if !source.exists() {
        return Err("La carpeta origen ya no existe.".to_string());
    }
    if is_reparse_point(&source) {
        return Ok(());
    }

    // 1. Cerrar cualquier proceso no crítico que haya arrancado antes que nosotros
    let locking = find_locking_processes(&[&source]);
    let pids: Vec<u32> = locking
        .into_iter()
        .filter(|p| !p.is_critical)
        .map(|p| p.pid)
        .collect();
    if !pids.is_empty() {
        let _ = terminate_processes(&pids);
    }

    // 2. Sincronización delta rápida (solo archivos faltantes o modificados)
    let (total_files, total_bytes) = sync_delta(&source, &target)?;

    // 3. Intercambio atómico: renombrar origen -> temporal y crear mklink al instante
    let short_id = &uuid::Uuid::new_v4().to_string()[..8];
    let staging = PathBuf::from(format!("{}.__mklink_boot_{}", source.display(), short_id));

    if let Err(e) = fs::rename(&source, &staging) {
        return Err(format!(
            "No se pudo liberar la carpeta origen en el arranque ({}). Tus archivos siguen intactos.",
            e
        ));
    }

    if let Err(err) = run_mklink(job.link_type, &source, &target) {
        let _ = fs::rename(&staging, &source);
        return Err(err);
    }

    // 4. Eliminar respaldo temporal y registrar en manifest
    let _ = if job.is_file {
        fs::remove_file(&staging)
    } else {
        fs::remove_dir_all(&staging)
    };

    let entry = LinkEntry {
        id: uuid::Uuid::new_v4().to_string(),
        name: job.name.clone(),
        source_path: job.source_path.clone(),
        target_path: job.target_path.clone(),
        link_type: job.link_type,
        is_file: job.is_file,
        size_bytes: total_bytes,
        file_count: total_files,
        created_at: chrono::Utc::now().to_rfc3339(),
    };

    upsert_entry(&job.drive, entry)?;
    Ok(())
}
