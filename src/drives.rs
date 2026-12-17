use crate::manifest::read_manifest;
use crate::models::DriveInfo;

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[cfg(windows)]
const DRIVE_REMOVABLE: u32 = 2;
#[cfg(windows)]
const DRIVE_FIXED: u32 = 3;

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Comprueba si el proceso actual se ejecuta con privilegios de Administrador en Windows.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }

    #[cfg(not(windows))]
    {
        false
    }
}

/// Devuelve el espacio libre disponible en bytes para una ruta o unidad (ej. `"D:\\"`).
pub fn get_free_space(drive_root: &str) -> Option<u64> {
    #[cfg(windows)]
    unsafe {
        let wide = to_wide_null(drive_root);
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            &mut total_bytes,
            &mut total_free,
        );
        if ok != 0 {
            Some(free_available)
        } else {
            None
        }
    }

    #[cfg(not(windows))]
    {
        let _ = drive_root;
        None
    }
}

/// Lista todas las unidades locales fijas y extraíbles disponibles en Windows.
pub fn list_drives() -> Vec<DriveInfo> {
    #[cfg(windows)]
    {
        let mut drives = Vec::new();
        let bitmask = unsafe { GetLogicalDrives() };

        for i in 0..26u8 {
            if (bitmask & (1 << i)) == 0 {
                continue;
            }
            let letter_char = (b'A' + i) as char;
            let letter = format!("{}:", letter_char);
            let root = format!("{}:\\", letter_char);
            let wide_root = to_wide_null(&root);

            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
                continue;
            }

            let mut vol_name = [0u16; 261];
            let mut fs_name = [0u16; 261];
            let vol_ok = unsafe {
                GetVolumeInformationW(
                    wide_root.as_ptr(),
                    vol_name.as_mut_ptr(),
                    vol_name.len() as u32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    fs_name.as_mut_ptr(),
                    fs_name.len() as u32,
                )
            };

            let label = if vol_ok != 0 {
                let len = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&vol_name[..len])
            } else {
                String::new()
            };

            let filesystem = if vol_ok != 0 {
                let len = fs_name.iter().position(|&c| c == 0).unwrap_or(0);
                String::from_utf16_lossy(&fs_name[..len])
            } else {
                "Desconocido".to_string()
            };

            let mut free_available: u64 = 0;
            let mut total_bytes: u64 = 0;
            let mut total_free: u64 = 0;
            unsafe {
                GetDiskFreeSpaceExW(
                    wide_root.as_ptr(),
                    &mut free_available,
                    &mut total_bytes,
                    &mut total_free,
                );
            }

            let (has_manifest, manifest_count) = match read_manifest(&letter) {
                Ok(Some(m)) => (true, m.entries.len()),
                _ => (false, 0),
            };

            drives.push(DriveInfo {
                letter,
                label: if label.is_empty() {
                    "Disco local".to_string()
                } else {
                    label
                },
                filesystem,
                total_bytes,
                free_bytes: free_available,
                has_manifest,
                manifest_count,
                is_removable: drive_type == DRIVE_REMOVABLE,
            });
        }
        drives
    }

    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Extrae la letra de unidad normalizada (ej. `"C:"`) a partir de una ruta de Windows.
pub fn extract_drive_letter(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}
