use crate::models::LockingProcess;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use walkdir::WalkDir;

const CRITICAL_PROCESSES: &[&str] = &[
    "system",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
    "lsass.exe",
    "services.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "explorer.exe",
    "sihost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "logonui.exe",
    "applicationframehost.exe",
    "textinputhost.exe",
    "ctfmon.exe",
];

/// Procesos auxiliares administrados por Windows que no deben relanzarse manualmente.
const SKIP_RELAUNCH_NAMES: &[&str] = &[
    "svchost.exe",
    "conhost.exe",
    "dllhost.exe",
    "rundll32.exe",
    "backgroundtaskhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "taskhostw.exe",
    "wmiprvse.exe",
    "sihost.exe",
];

/// Información capturada antes de cerrar un proceso para poder reabrirlo al terminar la operación.
#[derive(Debug, Clone)]
pub struct ClosedProcessInfo {
    pub exe_path: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
}

fn is_critical_process(pid: u32, name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    CRITICAL_PROCESSES.iter().any(|&c| lower == c)
}

fn should_skip_relaunch(name: &str, args: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    if SKIP_RELAUNCH_NAMES.iter().any(|&s| lower == s) {
        return true;
    }
    // Evitar relanzar subprocesos internos de Chromium/Electron (--type=renderer, --type=gpu-process, etc.)
    if args.iter().any(|a| a.starts_with("--type=")) {
        return true;
    }
    false
}

/// Comprueba rápidamente en Windows si un archivo está actualmente bloqueado por otro proceso
/// intentando abrirlo con `share_mode(0)` (acceso exclusivo temporal).
#[cfg(windows)]
fn is_file_locked_exclusive(path: &Path) -> bool {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    match OpenOptions::new().read(true).share_mode(0).open(path) {
        Ok(_) => false,
        Err(e) => matches!(e.raw_os_error(), Some(32) | Some(33)),
    }
}

/// Busca procesos que estén utilizando archivos dentro de `paths`
/// combinando `sysinfo`, prueba `share_mode(0)` y Windows Restart Manager (`rstrtmgr.dll`).
pub fn find_locking_processes(paths: &[&Path]) -> Vec<LockingProcess> {
    let self_pid = std::process::id();
    let mut found: HashMap<u32, LockingProcess> = HashMap::new();

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new()
            .with_exe(UpdateKind::Always)
            .with_cwd(UpdateKind::Always),
    );

    let normalized_roots: Vec<String> = paths
        .iter()
        .filter(|p| p.exists())
        .map(|p| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .trim_end_matches('\\')
                .to_string()
        })
        .collect();

    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid {
            continue;
        }
        let name = proc_info.name().to_string_lossy().to_string();
        let exe_str = proc_info.exe().map(|p| p.to_string_lossy().to_string());
        let cwd_str = proc_info.cwd().map(|p| p.to_string_lossy().to_string());

        let mut matched_reason = None;
        for root in &normalized_roots {
            if let Some(ref exe) = exe_str {
                if exe.to_ascii_lowercase().starts_with(root) {
                    matched_reason = Some("Ejecutable dentro de la carpeta".to_string());
                    break;
                }
            }
            if let Some(ref cwd) = cwd_str {
                if cwd.to_ascii_lowercase().starts_with(root) {
                    matched_reason = Some("Directorio activo del proceso".to_string());
                    break;
                }
            }
        }

        if let Some(reason) = matched_reason {
            found.insert(
                pid_u32,
                LockingProcess {
                    pid: pid_u32,
                    is_critical: is_critical_process(pid_u32, &name),
                    name,
                    exe_path: exe_str,
                    reason,
                },
            );
        }
    }

    #[cfg(windows)]
    {
        let mut locked_files: Vec<String> = Vec::new();
        let mut sample_files: Vec<String> = Vec::new();

        for &root in paths {
            if root.is_file() {
                locked_files.push(root.to_string_lossy().to_string());
            } else if root.is_dir() {
                for entry in WalkDir::new(root)
                    .max_depth(10)
                    .into_iter()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_file())
                    .take(15_000)
                {
                    let p = entry.path();
                    if is_file_locked_exclusive(p) {
                        locked_files.push(p.to_string_lossy().to_string());
                    } else if sample_files.len() < 300 {
                        sample_files.push(p.to_string_lossy().to_string());
                    }
                }
            }
        }

        let mut candidate_files = locked_files;
        candidate_files.extend(sample_files);

        if !candidate_files.is_empty() {
            let rm_procs = query_restart_manager(&candidate_files, self_pid);
            for mut p in rm_procs {
                if let Some(sys_p) = sys.process(Pid::from_u32(p.pid)) {
                    if p.exe_path.is_none() {
                        p.exe_path = sys_p.exe().map(|e| e.to_string_lossy().to_string());
                    }
                    if p.name.is_empty() {
                        p.name = sys_p.name().to_string_lossy().to_string();
                    }
                }
                p.is_critical = is_critical_process(p.pid, &p.name);
                found.entry(p.pid).or_insert(p);
            }
        }
    }

    let mut list: Vec<LockingProcess> = found.into_values().collect();
    list.sort_by(|a, b| a.is_critical.cmp(&b.is_critical).then(a.name.cmp(&b.name)));
    list
}

#[cfg(windows)]
fn query_restart_manager(files: &[String], self_pid: u32) -> Vec<LockingProcess> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::RestartManager::{
        RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
        RM_PROCESS_INFO,
    };

    let mut result = Vec::new();
    let mut session: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];

    let start_res = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if start_res != ERROR_SUCCESS {
        return result;
    }

    for chunk in files.chunks(100) {
        let wide_storage: Vec<Vec<u16>> = chunk
            .iter()
            .map(|f| OsStr::new(f).encode_wide().chain(std::iter::once(0)).collect())
            .collect();
        let ptrs: Vec<*const u16> = wide_storage.iter().map(|w| w.as_ptr()).collect();

        unsafe {
            RmRegisterResources(
                session,
                ptrs.len() as u32,
                ptrs.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            );
        }
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    let first_call = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    if first_call == ERROR_MORE_DATA && needed > 0 {
        let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; needed as usize];
        count = needed;
        let second_call = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };

        if second_call == ERROR_SUCCESS {
            for info in infos.into_iter().take(count as usize) {
                let pid = info.Process.dwProcessId;
                if pid == self_pid || pid == 0 {
                    continue;
                }
                let app_len = info
                    .strAppName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(info.strAppName.len());
                let name = String::from_utf16_lossy(&info.strAppName[..app_len]);

                result.push(LockingProcess {
                    pid,
                    name: if name.is_empty() {
                        format!("PID {}", pid)
                    } else {
                        name
                    },
                    exe_path: None,
                    reason: "Archivo abierto en uso (Restart Manager)".to_string(),
                    is_critical: false,
                });
            }
        }
    }

    unsafe {
        RmEndSession(session);
    }

    result
}

/// Captura los datos de lanzamiento (exe, args, cwd) de los procesos que se van a cerrar,
/// los termina y espera a que Windows libere sus handles.
/// Devuelve la lista de procesos cerrados elegibles para reabrirse automáticamente al finalizar.
pub fn terminate_processes(pids: &[u32]) -> Result<Vec<ClosedProcessInfo>, String> {
    if pids.is_empty() {
        return Ok(Vec::new());
    }

    let self_pid = std::process::id();

    // 1. Capturar información de cada proceso ANTES de terminarlo para poder reabrirlo luego
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always),
    );

    let mut snapshots: HashMap<u32, ClosedProcessInfo> = HashMap::new();
    for &pid in pids {
        if pid == self_pid || pid <= 4 {
            continue;
        }
        if let Some(p) = sys.process(Pid::from_u32(pid)) {
            if let Some(exe) = p.exe() {
                let name = p.name().to_string_lossy().to_string();
                let cmd_vec: Vec<String> = p
                    .cmd()
                    .iter()
                    .skip(1) // saltar argv[0] (el propio ejecutable)
                    .map(|s| s.to_string_lossy().to_string())
                    .collect();
                if !should_skip_relaunch(&name, &cmd_vec) {
                    snapshots.insert(
                        pid,
                        ClosedProcessInfo {
                            exe_path: exe.to_path_buf(),
                            args: cmd_vec,
                            cwd: p.cwd().map(|c| c.to_path_buf()),
                        },
                    );
                }
            }
        }
    }

    // 2. Terminar los procesos
    let mut closed = Vec::new();

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
            PROCESS_TERMINATE,
        };

        for &pid in pids {
            if pid == self_pid || pid <= 4 {
                continue;
            }
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
                if !handle.is_null() {
                    if TerminateProcess(handle, 1) != 0 {
                        WaitForSingleObject(handle, 2000);
                        if let Some(info) = snapshots.remove(&pid) {
                            closed.push(info);
                        }
                    }
                    CloseHandle(handle);
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        for &pid in pids {
            if pid == self_pid {
                continue;
            }
            if let Some(proc_info) = sys.process(Pid::from_u32(pid)) {
                if proc_info.kill() {
                    if let Some(info) = snapshots.remove(&pid) {
                        closed.push(info);
                    }
                }
            }
        }
    }

    std::thread::sleep(std::time::Duration::from_millis(400));
    Ok(closed)
}

/// Reabre automáticamente los procesos cerrados durante la operación que NO se hayan
/// reiniciado solos (por ejemplo servicios de Windows o apps con watchdog).
pub fn relaunch_closed_processes(closed: &[ClosedProcessInfo]) -> usize {
    if closed.is_empty() {
        return 0;
    }

    // Consultar qué ejecutables ya están corriendo nuevamente para no duplicarlos
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new().with_exe(UpdateKind::Always),
    );

    let running_exes: HashSet<String> = sys
        .processes()
        .values()
        .filter_map(|p| p.exe())
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();

    let mut launched_exes: HashSet<String> = HashSet::new();
    let mut relaunched = 0usize;

    for info in closed {
        let key = info.exe_path.to_string_lossy().to_ascii_lowercase();
        if running_exes.contains(&key) || launched_exes.contains(&key) {
            continue;
        }
        if !info.exe_path.exists() {
            continue;
        }

        let mut cmd = Command::new(&info.exe_path);
        if !info.args.is_empty() {
            cmd.args(&info.args);
        }
        if let Some(ref cwd) = info.cwd {
            if cwd.exists() {
                cmd.current_dir(cwd);
            }
        }

        if cmd.spawn().is_ok() {
            launched_exes.insert(key);
            relaunched += 1;
        }
    }

    relaunched
}
