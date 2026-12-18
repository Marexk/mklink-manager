//! Gestión de tareas pendientes:
//! - `pending_jobs.json`: tareas programadas para arranque normal (`ONSTART` como `SYSTEM`).
//! - `pending_safe.json`: tareas 100% portables para Modo Seguro (sin tocar registro, `bcdedit` ni tareas de Windows).
//!   Al abrir `mklink-manager.exe` en Modo Seguro (o con `--console`), se detecta automáticamente
//!   y abre una consola interactiva para copiar/sincronizar y crear los enlaces sin WebView2.

use crate::fs_ops::run_mklink;
use crate::manifest::{is_reparse_point, mklink_root_dir, normalize_drive, upsert_entry};
use crate::models::{LinkEntry, LinkType, PendingJob, PendingReport};
use crate::processes::{find_locking_processes, terminate_processes};
use std::fs;
use std::io::{self, Write};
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

fn pending_safe_path() -> PathBuf {
    app_root_dir().join("pending_safe.json")
}

fn pending_report_path() -> PathBuf {
    app_root_dir().join("pending_report.json")
}

/// Detecta si Windows se inició en Modo Seguro (`SM_CLEANBOOT != 0`).
pub fn is_safe_mode() -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CLEANBOOT};
        GetSystemMetrics(SM_CLEANBOOT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Abre o adjunta una consola visible en Windows incluso cuando el ejecutable compila
/// con `windows_subsystem = "windows"`, y configura UTF-8 para mostrar tildes y flechas.
fn attach_or_alloc_console() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{
            AllocConsole, AttachConsole, SetConsoleCP, SetConsoleOutputCP, SetConsoleTitleW,
            ATTACH_PARENT_PROCESS,
        };
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            let _ = AllocConsole();
        }
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
        let mut title: Vec<u16> = "MkLink Manager — Modo Consola (Modo Seguro)"
            .encode_utf16()
            .collect();
        title.push(0);
        let _ = SetConsoleTitleW(title.as_ptr());
    }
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

pub fn load_safe_jobs() -> Vec<PendingJob> {
    let path = pending_safe_path();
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

/// Guarda `pending_safe.json` sin tocar el registro, `bcdedit` ni el Programador de tareas.
fn save_safe_jobs(jobs: &[PendingJob]) -> Result<(), String> {
    let path = pending_safe_path();
    if jobs.is_empty() {
        let _ = fs::remove_file(&path);
        return Ok(());
    }
    let json = serde_json::to_string_pretty(jobs)
        .map_err(|e| format!("Error serializando tareas de Modo Seguro: {}", e))?;
    fs::write(&path, json).map_err(|e| format!("Error guardando {}: {}", path.display(), e))?;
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

/// Programa una nueva tarea para aplicarse automáticamente al arrancar Windows en modo normal.
pub fn schedule_pending_job(mut job: PendingJob) -> Result<(), String> {
    job.safe_mode = false;
    let mut jobs = load_pending_jobs();
    jobs.retain(|j| !j.source_path.eq_ignore_ascii_case(&job.source_path));
    jobs.push(job);
    save_pending_jobs(&jobs)
}

/// Guarda una tarea en `pending_safe.json` (100% portable, sin modificar Windows)
/// para ejecutarla manualmente al hacer doble clic en `mklink-manager.exe` dentro de Modo Seguro.
pub fn schedule_safe_job(mut job: PendingJob) -> Result<(), String> {
    job.safe_mode = true;
    let mut jobs = load_safe_jobs();
    jobs.retain(|j| !j.source_path.eq_ignore_ascii_case(&job.source_path));
    jobs.push(job);
    save_safe_jobs(&jobs)
}

/// Crea directamente una tarea en `pending_safe.json` desde la pestaña Crear enlace
/// (sin copiar todavía ni tocar Windows). En Modo Seguro la consola copiará todo y creará el enlace.
pub fn schedule_safe_direct(
    source_path: &str,
    target_drive: &str,
    link_type: LinkType,
) -> Result<PendingJob, String> {
    let source = PathBuf::from(source_path.trim());
    if !source.exists() {
        return Err(format!("La ruta origen no existe: {}", source.display()));
    }
    if is_reparse_point(&source) {
        return Err("La ruta origen ya es un enlace simbólico o junction.".to_string());
    }

    let is_file = source.is_file();
    if link_type.is_file_link() && !is_file {
        return Err("El enlace duro (/H) solo funciona con archivos, no con carpetas.".to_string());
    }
    if !link_type.is_file_link() && is_file {
        return Err("Los enlaces /J y /D requieren una carpeta, no un archivo.".to_string());
    }

    let base_name = source
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| "No se pudo determinar el nombre de la carpeta o archivo origen.".to_string())?;

    let drive = normalize_drive(target_drive);
    let target = mklink_root_dir(&drive).join(&base_name);

    if source
        .to_string_lossy()
        .eq_ignore_ascii_case(&target.to_string_lossy())
    {
        return Err("La ruta origen y destino no pueden ser iguales.".to_string());
    }

    let job = PendingJob {
        id: uuid::Uuid::new_v4().to_string(),
        name: base_name,
        source_path: source.to_string_lossy().to_string(),
        target_path: target.to_string_lossy().to_string(),
        drive,
        link_type,
        is_file,
        locked_files_count: 0,
        total_bytes: 0,
        total_files: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        safe_mode: true,
    };

    schedule_safe_job(job.clone())?;
    Ok(job)
}

/// Cancela una tarea pendiente (`pending_jobs.json` o `pending_safe.json`) y limpia la copia en destino si existe.
pub fn cancel_pending_job(job_id: &str, safe_mode: bool) -> Result<(), String> {
    if safe_mode {
        let mut jobs = load_safe_jobs();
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
        save_safe_jobs(&jobs)
    } else {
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
}

/// Descarta una copia parcial sin haberla programado.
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
fn sync_delta(src: &Path, dst: &Path, verbose: bool) -> Result<(u64, u64), String> {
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
            if verbose {
                println!("    [Copiado] {} ({})", src.display(), format_bytes(src_meta.len()));
            }
        } else if verbose {
            println!("    [Omitido - ya existe] {}", src.display());
        }
        return Ok((1, src_meta.len()));
    }

    fs::create_dir_all(dst).map_err(|e| format!("Error creando {}: {}", dst.display(), e))?;

    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    let mut copied_files = 0u64;
    let mut skipped_files = 0u64;
    let mut copied_bytes = 0u64;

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
            let len = src_meta.len();
            total_files += 1;
            total_bytes = total_bytes.saturating_add(len);

            let needs_copy = match fs::metadata(&dest_path) {
                Ok(dst_meta) => !same_file_meta(&src_meta, &dst_meta),
                Err(_) => true,
            };

            if needs_copy {
                if let Some(parent) = dest_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let copy_res = fs::copy(entry.path(), &dest_path).or_else(|_| {
                    std::thread::sleep(Duration::from_millis(250));
                    fs::copy(entry.path(), &dest_path)
                });
                match copy_res {
                    Ok(_) => {
                        copied_files += 1;
                        copied_bytes = copied_bytes.saturating_add(len);
                    }
                    Err(e) => {
                        return Err(format!(
                            "No se pudo copiar {}: {}",
                            entry.path().display(),
                            e
                        ));
                    }
                }
            } else {
                skipped_files += 1;
            }

            if verbose && total_files % 250 == 0 {
                print!(
                    "\r    Progreso: {} archivos revisados ({} copiados [{}], {} ya estaban)...   ",
                    total_files,
                    copied_files,
                    format_bytes(copied_bytes),
                    skipped_files
                );
                let _ = io::stdout().flush();
            }
        }
    }

    if verbose {
        println!(
            "\r    Sincronización completa: {} archivos totales ({} copiados [{}], {} ya en destino).   ",
            total_files,
            copied_files,
            format_bytes(copied_bytes),
            skipped_files
        );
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

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", val, UNITS[idx])
    }
}

/// Ejecutado al arrancar Windows como `SYSTEM` (`ONSTART`, antes del inicio de sesión)
/// SIN abrir WebView2 ni GPU. Solo procesa `pending_jobs.json` (nunca `pending_safe.json`).
pub fn execute_pending_jobs_headless() {
    let jobs = load_pending_jobs();
    if jobs.is_empty() {
        unregister_boot_task();
        return;
    }

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();

    for job in jobs {
        match apply_single_pending_job(&job, false) {
            Ok(()) => succeeded.push(format!("{} → {}", job.source_path, job.target_path)),
            Err(err) => failed.push(format!("{}: {}", job.name, err)),
        }
    }

    let _ = save_pending_jobs(&[]);
    save_report(&PendingReport {
        executed_at: chrono::Utc::now().to_rfc3339(),
        succeeded,
        failed,
    });
}

fn apply_single_pending_job(job: &PendingJob, verbose: bool) -> Result<(), String> {
    let source = PathBuf::from(&job.source_path);
    let target = PathBuf::from(&job.target_path);

    if !source.exists() {
        return Err("La carpeta o archivo origen ya no existe.".to_string());
    }
    if is_reparse_point(&source) {
        if verbose {
            println!("    [Info] El origen ya es un enlace simbólico o junction. Omitido.");
        }
        return Ok(());
    }

    // 1. Cerrar cualquier proceso no crítico que esté usando el origen (nunca cierra explorer.exe ni shell)
    if verbose {
        println!("  [1/4] Verificando procesos que bloqueen el origen...");
    }
    let locking = find_locking_processes(&[&source]);
    let pids: Vec<u32> = locking
        .into_iter()
        .filter(|p| !p.is_critical)
        .map(|p| p.pid)
        .collect();
    if !pids.is_empty() {
        if verbose {
            println!("        Cerrando {} proceso(s) no crítico(s)...", pids.len());
        }
        let _ = terminate_processes(&pids);
    }

    // 2. Copia / sincronización delta rápida
    if verbose {
        println!("  [2/4] Copiando / sincronizando hacia {} ...", target.display());
    }
    let (total_files, total_bytes) = sync_delta(&source, &target, verbose)?;

    // 3. Intercambio atómico: renombrar origen -> temporal y crear mklink al instante
    if verbose {
        println!("  [3/4] Creando enlace {} ...", job.link_type.as_flag());
    }
    let short_id = &uuid::Uuid::new_v4().to_string()[..8];
    let staging = PathBuf::from(format!("{}.__mklink_boot_{}", source.display(), short_id));

    if let Err(e) = fs::rename(&source, &staging) {
        return Err(format!(
            "No se pudo liberar la carpeta origen ({}). Tus archivos siguen intactos.",
            e
        ));
    }

    if let Err(err) = run_mklink(job.link_type, &source, &target) {
        let _ = fs::rename(&staging, &source);
        return Err(err);
    }

    // 4. Eliminar respaldo temporal y registrar en manifest
    if verbose {
        println!("  [4/4] Limpiando copia temporal y actualizando mklink.json...");
    }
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

fn read_line_trimmed() -> String {
    let mut input = String::new();
    let _ = io::stdin().read_line(&mut input);
    input.trim().to_string()
}

fn prompt_manual_link_console() {
    println!();
    println!("--- Crear enlace manualmente desde consola ---");
    print!("Ruta completa origen (ej. C:\\Users\\PC\\AppData\\Local\\NVIDIA): ");
    let _ = io::stdout().flush();
    let src_raw = read_line_trimmed().trim_matches('"').to_string();
    if src_raw.is_empty() {
        println!("Cancelado.");
        return;
    }

    print!("Letra de unidad destino (ej. D): ");
    let _ = io::stdout().flush();
    let drv_raw = read_line_trimmed();
    if drv_raw.is_empty() {
        println!("Cancelado.");
        return;
    }

    print!("Tipo de enlace [J = Junction (por defecto), D = Symlink, H = HardLink]: ");
    let _ = io::stdout().flush();
    let lt_raw = read_line_trimmed().to_ascii_uppercase();
    let link_type = match lt_raw.as_str() {
        "D" | "/D" => LinkType::D,
        "H" | "/H" => LinkType::H,
        _ => LinkType::J,
    };

    let source = PathBuf::from(&src_raw);
    if !source.exists() {
        println!("ERROR: La ruta origen no existe: {}", source.display());
        return;
    }
    let is_file = source.is_file();
    let base_name = match source.file_name() {
        Some(n) => n.to_string_lossy().to_string(),
        None => {
            println!("ERROR: No se pudo obtener el nombre de la ruta.");
            return;
        }
    };
    let drive = normalize_drive(&drv_raw);
    let target = mklink_root_dir(&drive).join(&base_name);

    let job = PendingJob {
        id: uuid::Uuid::new_v4().to_string(),
        name: base_name,
        source_path: source.to_string_lossy().to_string(),
        target_path: target.to_string_lossy().to_string(),
        drive,
        link_type,
        is_file,
        locked_files_count: 0,
        total_bytes: 0,
        total_files: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        safe_mode: true,
    };

    println!();
    println!(
        "Aplicando: {} ({}) → {}",
        job.source_path,
        job.link_type.as_flag(),
        job.target_path
    );
    match apply_single_pending_job(&job, true) {
        Ok(()) => println!("  [OK] Enlace creado y guardado en mklink.json."),
        Err(err) => println!("  [ERROR] {}", err),
    }
}

/// Modo consola interactivo: se abre automáticamente al ejecutar la app en Modo Seguro,
/// cuando se pasa `--console` o si WebView2 no puede inicializarse.
pub fn run_console_mode(reason: Option<&str>) {
    attach_or_alloc_console();

    let safe = is_safe_mode();
    println!("============================================================");
    println!("          MkLink Manager — Modo Consola Portable");
    println!("============================================================");
    if safe {
        println!("Estado del sistema : MODO SEGURO DETECTADO (sin WebView2)");
    } else if let Some(r) = reason {
        println!("Estado del sistema : Modo Consola ({})", r);
    } else {
        println!("Estado del sistema : Modo Consola manual (--console)");
    }
    println!("Carpeta de trabajo : {}", app_root_dir().display());
    println!();

    loop {
        let safe_jobs = load_safe_jobs();
        let boot_jobs = load_pending_jobs();
        let total_pending = safe_jobs.len() + boot_jobs.len();

        if total_pending == 0 {
            println!("No hay tareas pendientes en pending_safe.json ni en pending_jobs.json.");
            println!();
            println!("  [1] Crear un enlace nuevo manualmente desde consola");
            println!("  [0] Salir");
            print!("\nElige una opción [0]: ");
            let _ = io::stdout().flush();

            match read_line_trimmed().as_str() {
                "1" => {
                    prompt_manual_link_console();
                    println!();
                }
                _ => break,
            }
            continue;
        }

        println!("Tareas pendientes encontradas ({}):", total_pending);
        for (idx, j) in safe_jobs.iter().enumerate() {
            let precopy = if j.total_bytes > 0 {
                format!(" ({} pre-copiados)", format_bytes(j.total_bytes))
            } else {
                " (se copiará ahora)".to_string()
            };
            println!(
                "  {}. [Modo Seguro] {} ({}){}",
                idx + 1,
                j.name,
                j.link_type.as_flag(),
                precopy
            );
            println!("     Origen : {}", j.source_path);
            println!("     Destino: {}", j.target_path);
        }
        for (idx, j) in boot_jobs.iter().enumerate() {
            println!(
                "  {}. [Reinicio normal] {} ({})",
                safe_jobs.len() + idx + 1,
                j.name,
                j.link_type.as_flag()
            );
            println!("     Origen : {}", j.source_path);
            println!("     Destino: {}", j.target_path);
        }

        println!();
        println!("  [1] Ejecutar todas las tareas pendientes ahora (Por defecto: Enter)");
        println!("  [2] Crear un enlace nuevo manualmente desde consola");
        println!("  [3] Cancelar y limpiar tareas pendientes");
        println!("  [0] Salir");
        print!("\nElige una opción [1]: ");
        let _ = io::stdout().flush();

        let choice = read_line_trimmed();
        match choice.as_str() {
            "" | "1" => {
                let mut succeeded = Vec::new();
                let mut failed = Vec::new();
                let mut remaining_safe = Vec::new();
                let mut remaining_boot = Vec::new();

                for job in safe_jobs {
                    println!();
                    println!(
                        ">>> Procesando [Modo Seguro]: {} → {}",
                        job.source_path, job.target_path
                    );
                    match apply_single_pending_job(&job, true) {
                        Ok(()) => {
                            println!("  [OK] Enlace completado correctamente.");
                            succeeded.push(format!("{} → {}", job.source_path, job.target_path));
                        }
                        Err(err) => {
                            println!("  [ERROR] {}", err);
                            failed.push(format!("{}: {}", job.name, err));
                            remaining_safe.push(job);
                        }
                    }
                }

                for job in boot_jobs {
                    println!();
                    println!(
                        ">>> Procesando [Pendiente]: {} → {}",
                        job.source_path, job.target_path
                    );
                    match apply_single_pending_job(&job, true) {
                        Ok(()) => {
                            println!("  [OK] Enlace completado correctamente.");
                            succeeded.push(format!("{} → {}", job.source_path, job.target_path));
                        }
                        Err(err) => {
                            println!("  [ERROR] {}", err);
                            failed.push(format!("{}: {}", job.name, err));
                            remaining_boot.push(job);
                        }
                    }
                }

                let _ = save_safe_jobs(&remaining_safe);
                let _ = save_pending_jobs(&remaining_boot);
                save_report(&PendingReport {
                    executed_at: chrono::Utc::now().to_rfc3339(),
                    succeeded: succeeded.clone(),
                    failed: failed.clone(),
                });

                println!();
                println!("------------------------------------------------------------");
                println!(
                    "Resumen: {} completado(s), {} con error.",
                    succeeded.len(),
                    failed.len()
                );
                if failed.is_empty() {
                    println!("Ya puedes reiniciar Windows en modo normal.");
                }
                println!("------------------------------------------------------------");
                println!();
            }
            "2" => {
                prompt_manual_link_console();
                println!();
            }
            "3" => {
                for j in safe_jobs {
                    let _ = cancel_pending_job(&j.id, true);
                }
                for j in boot_jobs {
                    let _ = cancel_pending_job(&j.id, false);
                }
                println!("Tareas pendientes canceladas y copias parciales limpiadas.\n");
            }
            "0" => break,
            _ => println!("Opción no reconocida.\n"),
        }
    }

    print!("\nPresiona Enter para cerrar esta ventana...");
    let _ = io::stdout().flush();
    let _ = read_line_trimmed();
}
