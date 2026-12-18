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
    Active,
    ReadyToRestore,
    SourceConflict,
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
    pub letter: String,
    pub label: String,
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

/// Datos de una tarea pendiente para aplicarse al reiniciar (`pending_jobs.json`)
/// o manualmente en Modo Seguro mediante consola (`pending_safe.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingJob {
    pub id: String,
    pub name: String,
    pub source_path: String,
    pub target_path: String,
    pub drive: String,
    pub link_type: LinkType,
    pub is_file: bool,
    pub locked_files_count: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    pub created_at: String,
    #[serde(default)]
    pub safe_mode: bool,
}

/// Reporte generado tras ejecutar tareas pendientes al reiniciar o en Modo Seguro.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingReport {
    pub executed_at: String,
    pub succeeded: Vec<String>,
    pub failed: Vec<String>,
}

/// Evento de progreso enviado en tiempo real por SSE a la interfaz HTML.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub job_id: String,
    pub operation: String,
    pub phase: String,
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
    /// Si es `true`, la copia principal ya se realizó en destino y se ofrece finalizar al reiniciar o en Modo Seguro.
    #[serde(default)]
    pub needs_reboot: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pending_candidate: Option<PendingJob>,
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

#[derive(Debug, Deserialize)]
pub struct CreateLinkRequest {
    pub source_path: String,
    pub target_drive: String,
    pub link_type: LinkType,
    #[serde(default)]
    pub kill_pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
pub struct ScheduleSafeDirectRequest {
    pub source_path: String,
    pub target_drive: String,
    pub link_type: LinkType,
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
    #[serde(default)]
    pub backup_existing_conflicts: bool,
    #[serde(default)]
    pub kill_pids: Vec<u32>,
}

#[derive(Debug, Deserialize)]
pub struct DiscardCandidateRequest {
    pub target_path: String,
    pub is_file: bool,
}

#[derive(Debug, Deserialize)]
pub struct CancelPendingRequest {
    pub job_id: String,
    #[serde(default)]
    pub safe_mode: bool,
}

#[derive(Debug, Serialize)]
pub struct PendingStateResponse {
    pub jobs: Vec<PendingJob>,
    pub safe_jobs: Vec<PendingJob>,
    pub last_report: Option<PendingReport>,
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
