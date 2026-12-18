use serde::{Deserialize, Serialize};

/// Tipo de enlace de Windows `mklink`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkType {
    /// `/J` - Unión de directorio (Directory Junction) - Por defecto
    J,
    /// `/D` - Enlace simbólico de directorio (Directory Symlink)
    D,
    /// `/H` - Enlace duro de archivo (Hard Link, mismo volumen NTFS)
    H,
}

impl Default for LinkType {
    fn default() -> Self {
        Self::J
    }
}

impl LinkType {
    pub fn as_flag(&self) -> &'static str {
        match self {
            LinkType::J => "/J",
            LinkType::D => "/D",
            LinkType::H => "/H",
        }
    }

    pub fn is_file_link(&self) -> bool {
        matches!(self, LinkType::H)
    }
}

/// Manifest guardado por unidad en `<DRIVE>:\mklink\mklink.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub drive: String,
    pub updated_at: String,
    pub entries: Vec<LinkEntry>,
}

impl Manifest {
    pub fn new(drive: &str) -> Self {
        Self {
            schema_version: 1,
            drive: drive.to_string(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            entries: Vec::new(),
        }
    }
}

/// Entrada individual de un enlace en `mklink.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkEntry {
    pub id: String,
    pub name: String,
    pub source_path: String,
    pub target_path: String,
    pub link_type: LinkType,
    pub is_file: bool,
    pub size_bytes: u64,
    pub file_count: u64,
    pub created_at: String,
}

/// Estado en tiempo real de una entrada del manifest en el sistema actual.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// El enlace existe en `source_path` y el destino existe en `target_path`.
    Active,
    /// `target_path` existe en la unidad, pero `source_path` no existe (típico tras instalar Windows nuevo).
    ReadyToRestore,
    /// `target_path` existe, pero en `source_path` hay una carpeta/archivo normal (no enlace).
    SourceConflict,
    /// `target_path` ya no existe en la unidad de respaldo.
    TargetMissing,
}

/// Vista enriquecida de una entrada para la interfaz web.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedLinkEntry {
    pub drive: String,
    pub entry: LinkEntry,
    pub status: EntryStatus,
}

/// Información de una unidad de almacenamiento disponible.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    /// Ejemplo: `"D:"`
    pub letter: String,
    /// Ejemplo: `"Datos"`
    pub label: String,
    /// Ejemplo: `"NTFS"`
    pub filesystem: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub has_manifest: bool,
    pub manifest_count: usize,
    pub is_removable: bool,
}

/// Proceso que está utilizando o bloqueando la carpeta/archivo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub reason: String,
    pub is_critical: bool,
}

/// Evento de progreso enviado en tiempo real por SSE a la interfaz HTML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub job_id: String,
    pub operation: String, // "create" | "undo" | "restore"
    pub phase: String,     // "scanning" | "closing_processes" | "moving" | "linking" | "manifest" | "done" | "error"
    pub message: String,
    pub current_file: String,
    pub files_done: u64,
    pub total_files: u64,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub speed_bps: u64,
    pub finished: bool,
    pub error: Option<String>,
}

// --- Payloads de la API HTTP ---

#[derive(Debug, Deserialize)]
pub struct PickRequest {
    pub link_type: LinkType,
}

#[derive(Debug, Serialize)]
pub struct PickResponse {
    pub path: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CheckProcessesRequest {
    pub path: String,
    pub extra_path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckProcessesResponse {
    pub processes: Vec<LockingProcess>,
}

/// Estrategia de protección durante el movimiento de archivos antes de crear el enlace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveStrategy {
    /// Renombra y bloquea la ruta origen antes de copiar para impedir acceso a otras apps.
    Isolate,
    /// Marca los archivos origen como solo lectura mientras se copian para evitar escrituras.
    ReadOnly,
    /// Copia primero, cierra procesos justo antes del enlace, vacía la ruta y enlaza al instante.
    CloseBeforeLink,
}

impl Default for MoveStrategy {
    fn default() -> Self {
        Self::CloseBeforeLink
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateLinkRequest {
    pub source_path: String,
    pub target_drive: String,
    pub link_type: LinkType,
    #[serde(default)]
    pub strategy: MoveStrategy,
    #[serde(default)]
    pub kill_pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
pub struct UndoLinkRequest {
    pub drive: String,
    pub entry_id: String,
    #[serde(default)]
    pub kill_pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
pub struct RestoreLinksRequest {
    pub drive: String,
    pub entry_ids: Vec<String>,
    /// Si existe una carpeta normal en `source_path`, respaldarla como `<nombre>.bak_<timestamp>` antes de crear el enlace.
    #[serde(default)]
    pub backup_existing_conflicts: bool,
    #[serde(default)]
    pub kill_pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
pub struct OpenExplorerRequest {
    pub path: String,
}

#[derive(Debug, Serialize)]
pub struct SystemInfoResponse {
    pub is_admin: bool,
    pub os: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct JobStartedResponse {
    pub job_id: String,
}

#[derive(Debug, Serialize)]
pub struct ApiError {
    pub error: String,
}
