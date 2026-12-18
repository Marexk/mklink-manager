use crate::models::{EnrichedLinkEntry, EntryStatus, LinkEntry, Manifest};
use std::fs;
use std::path::{Path, PathBuf};

/// Devuelve la carpeta base `X:\mklink` para una unidad dada (ej. `"D:"` -> `D:\mklink`).
pub fn mklink_root_dir(drive: &str) -> PathBuf {
    let clean = normalize_drive(drive);
    PathBuf::from(format!("{}\\mklink", clean))
}

/// Devuelve la ruta del manifest `X:\mklink\mklink.json`.
pub fn manifest_path(drive: &str) -> PathBuf {
    mklink_root_dir(drive).join("mklink.json")
}

/// Normaliza `"d"`, `"d:"` o `"D:\\"` a `"D:"`.
pub fn normalize_drive(drive: &str) -> String {
    let trimmed = drive.trim().trim_end_matches('\\').trim_end_matches('/');
    if trimmed.len() == 1 {
        format!("{}:", trimmed.to_ascii_uppercase())
    } else if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        format!("{}:", trimmed[..1].to_ascii_uppercase())
    } else {
        trimmed.to_ascii_uppercase()
    }
}

/// Lee el manifest de la unidad si existe.
pub fn read_manifest(drive: &str) -> Result<Option<Manifest>, String> {
    let path = manifest_path(drive);
    if !path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(&path)
        .map_err(|e| format!("No se pudo leer {}: {}", path.display(), e))?;
    let manifest: Manifest = serde_json::from_str(&content)
        .map_err(|e| format!("JSON inválido en {}: {}", path.display(), e))?;
    Ok(Some(manifest))
}

/// Guarda el manifest de forma atómica (`mklink.json.tmp` -> `mklink.json`) para evitar corrupción.
pub fn write_manifest(drive: &str, manifest: &mut Manifest) -> Result<(), String> {
    let root = mklink_root_dir(drive);
    fs::create_dir_all(&root)
        .map_err(|e| format!("No se pudo crear la carpeta {}: {}", root.display(), e))?;

    manifest.drive = normalize_drive(drive);
    manifest.updated_at = chrono::Utc::now().to_rfc3339();

    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("Error serializando manifest: {}", e))?;

    let final_path = manifest_path(drive);
    let tmp_path = root.join("mklink.json.tmp");

    fs::write(&tmp_path, json)
        .map_err(|e| format!("Error escribiendo archivo temporal {}: {}", tmp_path.display(), e))?;
    fs::rename(&tmp_path, &final_path)
        .map_err(|e| format!("Error guardando manifest {}: {}", final_path.display(), e))?;

    Ok(())
}

/// Agrega o actualiza una entrada en el manifest de la unidad.
pub fn upsert_entry(drive: &str, entry: LinkEntry) -> Result<(), String> {
    let clean = normalize_drive(drive);
    let mut manifest = read_manifest(&clean)?.unwrap_or_else(|| Manifest::new(&clean));
    manifest.entries.retain(|e| e.id != entry.id && !e.source_path.eq_ignore_ascii_case(&entry.source_path));
    manifest.entries.push(entry);
    write_manifest(&clean, &mut manifest)
}

/// Elimina una entrada por ID del manifest de la unidad.
pub fn remove_entry(drive: &str, entry_id: &str) -> Result<Option<LinkEntry>, String> {
    let clean = normalize_drive(drive);
    let Some(mut manifest) = read_manifest(&clean)? else {
        return Ok(None);
    };
    let pos = manifest.entries.iter().position(|e| e.id == entry_id);
    let removed = pos.map(|idx| manifest.entries.remove(idx));
    if removed.is_some() {
        write_manifest(&clean, &mut manifest)?;
    }
    Ok(removed)
}

/// Determina si una ruta en Windows es un reparse point (junction o symlink).
pub fn is_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
        };

        let wide: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    #[cfg(not(windows))]
    {
        fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

/// Evalúa el estado actual de una entrada del manifest en el sistema.
pub fn inspect_entry_status(entry: &LinkEntry) -> EntryStatus {
    let source = Path::new(&entry.source_path);
    let target = Path::new(&entry.target_path);

    if !target.exists() {
        return EntryStatus::TargetMissing;
    }

    if entry.is_file {
        if source.exists() {
            return EntryStatus::Active;
        }
        return EntryStatus::ReadyToRestore;
    }

    if is_reparse_point(source) {
        EntryStatus::Active
    } else if source.exists() {
        EntryStatus::SourceConflict
    } else {
        EntryStatus::ReadyToRestore
    }
}

/// Devuelve todas las entradas de los manifests de las unidades proporcionadas con su estado actual.
pub fn list_all_entries(drives: &[String]) -> Vec<EnrichedLinkEntry> {
    let mut result = Vec::new();
    for drive in drives {
        if let Ok(Some(manifest)) = read_manifest(drive) {
            for entry in manifest.entries {
                let status = inspect_entry_status(&entry);
                result.push(EnrichedLinkEntry {
                    drive: manifest.drive.clone(),
                    entry,
                    status,
                });
            }
        }
    }
    result
}

/// Resuelve la ruta destino dentro de `X:\mklink\<nombre>` sin crear carpetas `_2` por restos fallidos:
/// - Si `X:\mklink\<nombre>` no existe -> la usa directamente.
/// - Si existe y pertenece a OTRA entrada activa registrada en `mklink.json` -> desambigua con `_2`, `_3`, etc.
/// - Si existe pero NO está en `mklink.json` (carpeta huérfana/manual) -> devuelve error claro en lugar de crear `_2` silenciosamente.
pub fn resolve_target_path(drive: &str, base_name: &str) -> Result<PathBuf, String> {
    let root = mklink_root_dir(drive);
    let candidate = root.join(base_name);
    if !candidate.exists() {
        return Ok(candidate);
    }

    let manifest = read_manifest(drive)?;
    let is_registered = manifest.as_ref().map_or(false, |m| {
        m.entries
            .iter()
            .any(|e| Path::new(&e.target_path).to_string_lossy().eq_ignore_ascii_case(&candidate.to_string_lossy()))
    });

    if !is_registered {
        return Err(format!(
            "Ya existe '{}' en la unidad destino y no está registrado en mklink.json (posiblemente un resto de un intento anterior). Bórralo o muévelo antes de volver a intentar.",
            candidate.display()
        ));
    }

    // Colisión legítima con otro enlace distinto registrado en mklink.json
    let path_obj = Path::new(base_name);
    let stem = path_obj
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(base_name);
    let ext = path_obj.extension().and_then(|e| e.to_str());

    for n in 2..1000 {
        let next_name = match ext {
            Some(e) => format!("{}_{}.{}", stem, n, e),
            None => format!("{}_{}", stem, n),
        };
        let next = root.join(next_name);
        if !next.exists() {
            return Ok(next);
        }
    }
    Ok(root.join(format!("{}_{}", base_name, uuid::Uuid::new_v4())))
}
