use crate::models::LockingProcess;
use std::collections::HashMap;
use std::path::Path;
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
];

fn is_critical_process(pid: u32, name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    CRITICAL_PROCESSES.iter().any(|&c| lower == c)
}

/// Busca procesos que estén utilizando archivos dentro de `target_path`
/// combinando Windows Restart Manager (`rstrtmgr.dll`) y escaneo de ejecutables/CWD con `sysinfo`.
pub fn find_locking_processes(paths: &[&Path]) -> Vec<LockingProcess> {
    let self_pid = std::process::id();
    let mut found: HashMap<u32, LockingProcess> = HashMap::new();

    // 1. Escaneo rápido con sysinfo (procesos cuyo .exe o directorio de trabajo esté dentro de la carpeta)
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

    // 2. Windows Restart Manager API para detectar archivos bloqueados por handles abiertos
    #[cfg(windows)]
    {
        let mut candidate_files: Vec<String> = Vec::new();
        for &root in paths {
            if root.is_file() {
                candidate_files.push(root.to_string_lossy().to_string());
            } else if root.is_dir() {
                // Capamos a 400 archivos para mantener la respuesta ágil (< 1s)
                for entry in WalkDir::new(root)
                    .max_depth(6)
                    .into_iter()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_file())
                    .take(400)
                {
                    candidate_files.push(entry.path().to_string_lossy().to_string());
                }
            }
        }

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

    // Registrar en lotes de 100 archivos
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

/// Cierra los procesos autorizados por el usuario y espera brevemente a que liberen los archivos.
pub fn terminate_processes(pids: &[u32]) -> Result<usize, String> {
    if pids.is_empty() {
        return Ok(0);
    }

    let self_pid = std::process::id();
    let mut killed = 0usize;

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };

        for &pid in pids {
            if pid == self_pid || pid <= 4 {
                continue;
            }
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    if TerminateProcess(handle, 1) != 0 {
                        killed += 1;
                    }
                    CloseHandle(handle);
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        for &pid in pids {
            if pid == self_pid {
                continue;
            }
            if let Some(proc_info) = sys.process(Pid::from_u32(pid)) {
                if proc_info.kill() {
                    killed += 1;
                }
            }
        }
    }

    // Dar tiempo al sistema operativo para liberar handles de archivo
    std::thread::sleep(std::time::Duration::from_millis(600));
    Ok(killed)
}
