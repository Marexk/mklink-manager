#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analyzer;
mod drives;
mod fs_ops;
mod manifest;
mod models;
mod pending;
mod processes;

use analyzer::{AnalyzeViewResponse, FileNode, ScanProgressEvent};
use axum::{
    extract::State,
    http::StatusCode,
    response::{
        sse::{Event as SseEvent, KeepAlive, Sse},
        Html, IntoResponse, Json,
    },
    routing::{get, post},
    Router,
};
use futures_util::stream::Stream;
use models::{
    ApiError, CancelPendingRequest, CheckProcessesRequest, CheckProcessesResponse,
    CreateLinkRequest, DiscardCandidateRequest, JobStartedResponse, OpenExplorerRequest,
    PendingJob, PendingStateResponse, PickRequest, PickResponse, ProgressEvent,
    RestoreLinksRequest, ScheduleSafeDirectRequest, SystemInfoResponse, UndoLinkRequest,
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use wry::{WebContext, WebViewBuilder};

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Clone)]
struct AppState {
    progress_tx: Arc<broadcast::Sender<ProgressEvent>>,
    scan_tx: Arc<broadcast::Sender<ScanProgressEvent>>,
    last_scan: Arc<RwLock<Option<Arc<FileNode>>>>,
    scan_cancel: Arc<Mutex<Arc<AtomicBool>>>,
}

#[derive(Debug, Deserialize)]
struct AnalyzeStartRequest {
    path: String,
}

#[derive(Debug, Serialize)]
struct AnalyzeStartResponse {
    scan_id: String,
}

#[derive(Debug, Deserialize)]
struct AnalyzeViewRequest {
    path: Option<String>,
    width: f64,
    height: f64,
}

/// Devuelve la carpeta portable `.webview2` dentro de la misma raíz del ejecutable.
/// De esta forma WebView2 nunca crea perfiles ni residuos en `%APPDATA%` o `%LOCALAPPDATA%`.
fn portable_webview_data_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let data_dir = exe_dir.join(".webview2");
    let _ = std::fs::create_dir_all(&data_dir);
    data_dir
}

fn main() {
    // 0. Modo silencioso al arrancar Windows (ONSTART): ejecuta pending_jobs.json SIN abrir WebView2 ni GPU
    if std::env::args().any(|arg| arg == "--apply-pending") {
        pending::execute_pending_jobs_headless();
        return;
    }

    // 0b. Modo consola interactivo: automático en Modo Seguro de Windows o mediante --console
    if std::env::args().any(|arg| arg == "--console") || pending::is_safe_mode() {
        pending::run_console_mode(None);
        return;
    }

    // 1. Iniciar servidor HTTP + SSE local en un hilo dedicado con Tokio
    let (addr_tx, addr_rx) = mpsc::channel::<String>();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("No se pudo iniciar el runtime Tokio");

        rt.block_on(async move {
            let (progress_tx, _) = broadcast::channel::<ProgressEvent>(256);
            let (scan_tx, _) = broadcast::channel::<ScanProgressEvent>(256);
            let state = AppState {
                progress_tx: Arc::new(progress_tx),
                scan_tx: Arc::new(scan_tx),
                last_scan: Arc::new(RwLock::new(None)),
                scan_cancel: Arc::new(Mutex::new(Arc::new(AtomicBool::new(false)))),
            };

            let app = Router::new()
                .route("/", get(serve_index))
                .route("/api/system", get(api_system_info))
                .route("/api/drives", get(api_list_drives))
                .route("/api/links", get(api_list_links))
                .route("/api/pick", post(api_pick_path))
                .route("/api/check-processes", post(api_check_processes))
                .route("/api/create", post(api_create_link))
                .route("/api/undo", post(api_undo_link))
                .route("/api/restore", post(api_restore_links))
                .route("/api/open-explorer", post(api_open_explorer))
                .route("/api/events", get(api_sse_events))
                .route("/api/pending", get(api_list_pending))
                .route("/api/pending/schedule", post(api_schedule_pending))
                .route("/api/pending/schedule-safe", post(api_schedule_safe))
                .route("/api/pending/schedule-safe-direct", post(api_schedule_safe_direct))
                .route("/api/pending/cancel", post(api_cancel_pending))
                .route("/api/pending/discard", post(api_discard_candidate))
                .route("/api/analyze/start", post(api_analyze_start))
                .route("/api/analyze/cancel", post(api_analyze_cancel))
                .route("/api/analyze/view", post(api_analyze_view))
                .route("/api/analyze/events", get(api_analyze_sse_events))
                .with_state(state);

            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("No se pudo iniciar el servidor local");
            let addr = listener.local_addr().unwrap();
            let url = format!("http://127.0.0.1:{}", addr.port());
            let _ = addr_tx.send(url);

            axum::serve(listener, app)
                .await
                .expect("Error ejecutando el servidor HTTP local");
        });
    });

    let url = addr_rx
        .recv()
        .expect("No se recibió la dirección del servidor local");

    // 2. Configurar WebView2 en modo 100% portable y SIN aceleración GPU
    //    (así nuestro propio WebView2 nunca bloquea carpetas de caché GPU como NVIDIA\DXCache)
    let webview_data_dir = portable_webview_data_dir();
    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &webview_data_dir);
    std::env::set_var(
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "--disable-gpu --disable-gpu-compositing",
    );

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("MkLink Manager — Gestor Portable de Enlaces")
        .with_inner_size(LogicalSize::new(1220.0, 800.0))
        .with_min_inner_size(LogicalSize::new(900.0, 640.0))
        .build(&event_loop)
        .expect("No se pudo crear la ventana principal");

    let mut web_context = WebContext::new(Some(webview_data_dir));
    let _webview = match WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(&url)
        .with_background_color((11, 17, 32, 255))
        .with_devtools(cfg!(debug_assertions))
        .build(&window)
    {
        Ok(wv) => wv,
        Err(_) => {
            drop(window);
            pending::run_console_mode(Some("WebView2 no disponible en este entorno"));
            return;
        }
    };

    // 3. Bucle de eventos nativo
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn api_system_info() -> Json<SystemInfoResponse> {
    Json(SystemInfoResponse {
        is_admin: drives::is_elevated(),
        os: std::env::consts::OS.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn api_list_drives() -> impl IntoResponse {
    let list = tokio::task::spawn_blocking(drives::list_drives)
        .await
        .unwrap_or_default();
    Json(list)
}

async fn api_list_links() -> impl IntoResponse {
    let entries = tokio::task::spawn_blocking(|| {
        let drive_letters: Vec<String> = drives::list_drives()
            .into_iter()
            .map(|d| d.letter)
            .collect();
        manifest::list_all_entries(&drive_letters)
    })
    .await
    .unwrap_or_default();
    Json(entries)
}

async fn api_pick_path(Json(req): Json<PickRequest>) -> Json<PickResponse> {
    let path = tokio::task::spawn_blocking(move || {
        if req.link_type.is_file_link() {
            rfd::FileDialog::new()
                .set_title("Selecciona el archivo origen para Enlace duro (/H)")
                .pick_file()
        } else {
            rfd::FileDialog::new()
                .set_title("Selecciona la carpeta origen")
                .pick_folder()
        }
        .map(|p| p.to_string_lossy().to_string())
    })
    .await
    .ok()
    .flatten();

    Json(PickResponse { path })
}

async fn api_check_processes(
    Json(req): Json<CheckProcessesRequest>,
) -> Json<CheckProcessesResponse> {
    let procs = tokio::task::spawn_blocking(move || {
        let p1 = PathBuf::from(req.path.trim());
        let p2 = req.extra_path.as_deref().map(|s| PathBuf::from(s.trim()));
        let mut refs: Vec<&std::path::Path> = vec![p1.as_path()];
        if let Some(ref extra) = p2 {
            refs.push(extra.as_path());
        }
        processes::find_locking_processes(&refs)
    })
    .await
    .unwrap_or_default();

    Json(CheckProcessesResponse { processes: procs })
}

async fn api_create_link(
    State(state): State<AppState>,
    Json(req): Json<CreateLinkRequest>,
) -> Result<Json<JobStartedResponse>, (StatusCode, Json<ApiError>)> {
    if req.source_path.trim().is_empty() || req.target_drive.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: "Debes indicar la ruta origen y la unidad destino.".to_string(),
            }),
        ));
    }

    let job_id = uuid::Uuid::new_v4().to_string();
    let tx = (*state.progress_tx).clone();
    let job_clone = job_id.clone();

    tokio::task::spawn_blocking(move || {
        fs_ops::execute_create_link(
            job_clone,
            req.source_path,
            req.target_drive,
            req.link_type,
            req.kill_pids,
            tx,
        );
    });

    Ok(Json(JobStartedResponse { job_id }))
}

async fn api_undo_link(
    State(state): State<AppState>,
    Json(req): Json<UndoLinkRequest>,
) -> Json<JobStartedResponse> {
    let job_id = uuid::Uuid::new_v4().to_string();
    let tx = (*state.progress_tx).clone();
    let job_clone = job_id.clone();

    tokio::task::spawn_blocking(move || {
        fs_ops::execute_undo_link(job_clone, req.drive, req.entry_id, req.kill_pids, tx);
    });

    Json(JobStartedResponse { job_id })
}

async fn api_restore_links(
    State(state): State<AppState>,
    Json(req): Json<RestoreLinksRequest>,
) -> Json<JobStartedResponse> {
    let job_id = uuid::Uuid::new_v4().to_string();
    let tx = (*state.progress_tx).clone();
    let job_clone = job_id.clone();

    tokio::task::spawn_blocking(move || {
        fs_ops::execute_restore_links(
            job_clone,
            req.drive,
            req.entry_ids,
            req.backup_existing_conflicts,
            req.kill_pids,
            tx,
        );
    });

    Json(JobStartedResponse { job_id })
}

async fn api_open_explorer(Json(req): Json<OpenExplorerRequest>) -> StatusCode {
    #[cfg(windows)]
    {
        let _ = Command::new("explorer").arg(req.path).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = req.path;
    }
    StatusCode::NO_CONTENT
}

async fn api_sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = state.progress_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(progress) => {
            let json = serde_json::to_string(&progress).unwrap_or_default();
            Some(Ok(SseEvent::default().data(json)))
        }
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

// --- Endpoints de Tareas Pendientes al Reiniciar (RunOnce) ---

async fn api_list_pending() -> Json<PendingStateResponse> {
    let resp = tokio::task::spawn_blocking(|| PendingStateResponse {
        jobs: pending::load_pending_jobs(),
        safe_jobs: pending::load_safe_jobs(),
        last_report: pending::load_and_clear_report(),
    })
    .await
    .unwrap_or(PendingStateResponse {
        jobs: Vec::new(),
        safe_jobs: Vec::new(),
        last_report: None,
    });
    Json(resp)
}

async fn api_schedule_pending(
    Json(job): Json<PendingJob>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    let res = tokio::task::spawn_blocking(move || pending::schedule_pending_job(job))
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    error: e.to_string(),
                }),
            )
        })?;

    match res {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(err) => Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ApiError { error: err }))),
    }
}

async fn api_schedule_safe(
    Json(job): Json<PendingJob>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    let res = tokio::task::spawn_blocking(move || pending::schedule_safe_job(job))
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    error: e.to_string(),
                }),
            )
        })?;

    match res {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(err) => Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ApiError { error: err }))),
    }
}

async fn api_schedule_safe_direct(
    Json(req): Json<ScheduleSafeDirectRequest>,
) -> Result<Json<PendingJob>, (StatusCode, Json<ApiError>)> {
    if req.source_path.trim().is_empty() || req.target_drive.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: "Debes indicar la ruta origen y la unidad destino.".to_string(),
            }),
        ));
    }
    let res = tokio::task::spawn_blocking(move || {
        pending::schedule_safe_direct(&req.source_path, &req.target_drive, req.link_type)
    })
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiError {
                error: e.to_string(),
            }),
        )
    })?;

    match res {
        Ok(job) => Ok(Json(job)),
        Err(err) => Err((StatusCode::BAD_REQUEST, Json(ApiError { error: err }))),
    }
}

async fn api_cancel_pending(
    Json(req): Json<CancelPendingRequest>,
) -> Result<StatusCode, (StatusCode, Json<ApiError>)> {
    let res = tokio::task::spawn_blocking(move || pending::cancel_pending_job(&req.job_id, req.safe_mode))
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiError {
                    error: e.to_string(),
                }),
            )
        })?;

    match res {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(err) => Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ApiError { error: err }))),
    }
}

async fn api_discard_candidate(Json(req): Json<DiscardCandidateRequest>) -> StatusCode {
    let _ = tokio::task::spawn_blocking(move || {
        pending::discard_target_copy(&req.target_path, req.is_file);
    })
    .await;
    StatusCode::NO_CONTENT
}

// --- Endpoints del Analizador de Espacio (Escaneo Paralelo + Squarified Treemap) ---

async fn api_analyze_start(
    State(state): State<AppState>,
    Json(req): Json<AnalyzeStartRequest>,
) -> Result<Json<AnalyzeStartResponse>, (StatusCode, Json<ApiError>)> {
    let path = req.path.trim().to_string();
    if path.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: "Debes indicar una unidad o carpeta para analizar.".to_string(),
            }),
        ));
    }

    let new_cancel = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.scan_cancel.lock() {
        guard.store(true, Ordering::Relaxed);
        *guard = new_cancel.clone();
    }

    let scan_id = uuid::Uuid::new_v4().to_string();
    let scan_id_clone = scan_id.clone();
    let tx = (*state.scan_tx).clone();
    let last_scan = state.last_scan.clone();

    tokio::task::spawn_blocking(move || {
        match analyzer::run_parallel_scan(scan_id_clone.clone(), path.clone(), new_cancel, tx.clone()) {
            Ok(tree) => {
                if let Ok(mut guard) = last_scan.write() {
                    *guard = Some(Arc::new(tree));
                }
            }
            Err(err) => {
                let _ = tx.send(ScanProgressEvent {
                    scan_id: scan_id_clone,
                    root_path: path,
                    files_scanned: 0,
                    dirs_scanned: 0,
                    bytes_scanned: 0,
                    current_path: String::new(),
                    elapsed_ms: 0,
                    finished: true,
                    cancelled: false,
                    error: Some(err),
                });
            }
        }
    });

    Ok(Json(AnalyzeStartResponse { scan_id }))
}

async fn api_analyze_cancel(State(state): State<AppState>) -> StatusCode {
    if let Ok(guard) = state.scan_cancel.lock() {
        guard.store(true, Ordering::Relaxed);
    }
    StatusCode::NO_CONTENT
}

async fn api_analyze_view(
    State(state): State<AppState>,
    Json(req): Json<AnalyzeViewRequest>,
) -> Result<Json<AnalyzeViewResponse>, (StatusCode, Json<ApiError>)> {
    let tree_opt = state.last_scan.read().ok().and_then(|g| g.clone());

    let Some(root) = tree_opt else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Aún no hay ningún escaneo completado.".to_string(),
            }),
        ));
    };

    let view = analyzer::build_view(&root, req.path.as_deref(), req.width, req.height);
    Ok(Json(view))
}

async fn api_analyze_sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = state.scan_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => {
            let json = serde_json::to_string(&ev).unwrap_or_default();
            Some(Ok(SseEvent::default().data(json)))
        }
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}
