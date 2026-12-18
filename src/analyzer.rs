//! Analizador de espacio en disco implementado desde cero en Rust:
//! - Escaneo paralelo de directorios con `rayon` (evitando bucles por symlinks/junctions)
//! - Cálculo acumulado de espacio ocupado, conteo de archivos y estadísticas por extensión
//! - Motor de generación de mapas de árbol (Squarified Treemap, Bruls et al. 2000)

use crate::manifest::is_reparse_point;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

/// Límite de archivos directos individuales retenidos por carpeta para mantener bajo consumo de RAM.
/// Los archivos restantes se agrupan en un nodo resumen conservando el tamaño exacto total.
const MAX_DIRECT_FILES_PER_DIR: usize = 60;

#[derive(Debug, Clone)]
pub struct FileNode {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub file_count: u64,
    pub dir_count: u64,
    pub extension: String,
    pub children: Vec<FileNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgressEvent {
    pub scan_id: String,
    pub root_path: String,
    pub files_scanned: u64,
    pub dirs_scanned: u64,
    pub bytes_scanned: u64,
    pub current_path: String,
    pub elapsed_ms: u64,
    pub finished: bool,
    pub cancelled: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreemapRect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub file_count: u64,
    pub extension: String,
    pub color: String,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildSummary {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub file_count: u64,
    pub dir_count: u64,
    pub extension: String,
    pub color: String,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionStat {
    pub extension: String,
    pub size: u64,
    pub count: u64,
    pub color: String,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreadcrumbItem {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzeViewResponse {
    pub root_path: String,
    pub current_path: String,
    pub current_name: String,
    pub total_size: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub rects: Vec<TreemapRect>,
    pub top_children: Vec<ChildSummary>,
    pub extensions: Vec<ExtensionStat>,
}

struct ScanCounters {
    files: AtomicU64,
    dirs: AtomicU64,
    bytes: AtomicU64,
    current_path: Mutex<String>,
    cancelled: Arc<AtomicBool>,
}

/// Asigna un color semántico por tipo/extensión de archivo o carpeta.
pub fn color_for_item(is_dir: bool, extension: &str, name: &str) -> String {
    if is_dir {
        // Paleta armónica para carpetas basada en hash determinista del nombre
        const DIR_PALETTE: &[&str] = &[
            "#4f46e5", // indigo
            "#0891b2", // cyan
            "#2563eb", // blue
            "#7c3aed", // violet
            "#0d9488", // teal
            "#0284c7", // sky
            "#6366f1", // indigo-light
            "#14b8a6", // teal-light
        ];
        let hash = name
            .bytes()
            .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
        return DIR_PALETTE[hash % DIR_PALETTE.len()].to_string();
    }

    match extension {
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "webm" | "m4v" => "#ef4444",
        "zip" | "7z" | "rar" | "tar" | "gz" | "xz" | "iso" | "cab" => "#f59e0b",
        "pak" | "vpk" | "bin" | "dat" | "assets" | "img" | "vhdx" | "vmdk" | "wad" => "#8b5cf6",
        "exe" | "dll" | "msi" | "sys" | "pdb" | "lib" | "so" => "#3b82f6",
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "psd" | "raw" | "svg" => "#10b981",
        "mp3" | "flac" | "wav" | "ogg" | "aac" | "m4a" => "#ec4899",
        "rs" | "js" | "ts" | "py" | "cpp" | "c" | "h" | "json" | "xml" | "html" | "css" | "md" => "#06b6d4",
        "pdf" | "docx" | "xlsx" | "pptx" | "txt" | "log" | "csv" => "#84cc16",
        _ => "#64748b",
    }
    .to_string()
}

fn extract_extension(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Escaneo paralelo recursivo de directorios usando `rayon`.
fn scan_recursive(path: &Path, counters: &ScanCounters) -> Option<FileNode> {
    if counters.cancelled.load(Ordering::Relaxed) {
        return None;
    }

    let dir_count_now = counters.dirs.fetch_add(1, Ordering::Relaxed);
    if dir_count_now % 48 == 0 {
        if let Ok(mut cur) = counters.current_path.try_lock() {
            *cur = path.to_string_lossy().to_string();
        }
    }

    let read_dir = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(_) => {
            // Sin permisos (ej. System Volume Information) -> devolver nodo vacío sin abortar el escaneo
            return Some(FileNode {
                name: display_name(path),
                path: path.to_string_lossy().to_string(),
                size: 0,
                is_dir: true,
                file_count: 0,
                dir_count: 0,
                extension: String::new(),
                children: Vec::new(),
            });
        }
    };

    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut direct_files: Vec<FileNode> = Vec::new();

    for entry_res in read_dir {
        if counters.cancelled.load(Ordering::Relaxed) {
            return None;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let entry_path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };

        // Ignorar symlinks y uniones (junctions) para evitar bucles infinitos o doble conteo
        if ft.is_symlink() || is_reparse_point(&entry_path) {
            continue;
        }

        if ft.is_dir() {
            subdirs.push(entry_path);
        } else if ft.is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            counters.files.fetch_add(1, Ordering::Relaxed);
            counters.bytes.fetch_add(size, Ordering::Relaxed);

            let ext = extract_extension(&entry_path);
            direct_files.push(FileNode {
                name: display_name(&entry_path),
                path: entry_path.to_string_lossy().to_string(),
                size,
                is_dir: false,
                file_count: 1,
                dir_count: 0,
                extension: ext,
                children: Vec::new(),
            });
        }
    }

    // Procesar subdirectorios en paralelo con work-stealing de Rayon
    let subdir_nodes: Vec<FileNode> = subdirs
        .par_iter()
        .filter_map(|sub| scan_recursive(sub, counters))
        .collect();

    if counters.cancelled.load(Ordering::Relaxed) {
        return None;
    }

    let mut total_size: u64 = 0;
    let mut total_files: u64 = 0;
    let mut total_dirs: u64 = subdir_nodes.len() as u64;

    for node in &subdir_nodes {
        total_size = total_size.saturating_add(node.size);
        total_files = total_files.saturating_add(node.file_count);
        total_dirs = total_dirs.saturating_add(node.dir_count);
    }

    // Ordenar archivos directos por tamaño y compactar la cola pequeña si hay demasiados
    direct_files.sort_unstable_by(|a, b| b.size.cmp(&a.size));
    for f in &direct_files {
        total_size = total_size.saturating_add(f.size);
        total_files = total_files.saturating_add(1);
    }

    let mut children = subdir_nodes;
    if direct_files.len() > MAX_DIRECT_FILES_PER_DIR {
        let tail = direct_files.split_off(MAX_DIRECT_FILES_PER_DIR);
        let tail_count = tail.len() as u64;
        let tail_size: u64 = tail.iter().map(|f| f.size).sum();
        children.extend(direct_files);
        if tail_size > 0 {
            children.push(FileNode {
                name: format!("({} archivos pequeños)", tail_count),
                path: path.to_string_lossy().to_string(),
                size: tail_size,
                is_dir: false,
                file_count: tail_count,
                dir_count: 0,
                extension: "otros".to_string(),
                children: Vec::new(),
            });
        }
    } else {
        children.extend(direct_files);
    }

    // Ordenar todos los hijos (carpetas + archivos) de mayor a menor espacio ocupado
    children.sort_unstable_by(|a, b| b.size.cmp(&a.size));

    Some(FileNode {
        name: display_name(path),
        path: path.to_string_lossy().to_string(),
        size: total_size,
        is_dir: true,
        file_count: total_files,
        dir_count: total_dirs,
        extension: String::new(),
        children,
    })
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

/// Ejecuta el escaneo paralelo completo emitiendo progreso en tiempo real por SSE.
pub fn run_parallel_scan(
    scan_id: String,
    root_path_str: String,
    cancelled: Arc<AtomicBool>,
    tx: broadcast::Sender<ScanProgressEvent>,
) -> Result<FileNode, String> {
    let normalized = if root_path_str.len() == 2 && root_path_str.ends_with(':') {
        format!("{}\\", root_path_str)
    } else {
        root_path_str.clone()
    };

    let root = PathBuf::from(&normalized);
    if !root.exists() {
        return Err(format!("La ruta a analizar no existe: {}", root.display()));
    }

    let start = Instant::now();
    let counters = Arc::new(ScanCounters {
        files: AtomicU64::new(0),
        dirs: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        current_path: Mutex::new(normalized.clone()),
        cancelled: cancelled.clone(),
    });

    let done_flag = Arc::new(AtomicBool::new(false));
    let reporter_done = done_flag.clone();
    let reporter_counters = counters.clone();
    let reporter_tx = tx.clone();
    let reporter_scan_id = scan_id.clone();
    let reporter_root = normalized.clone();

    // Hilo ligero que publica estadísticas cada 120 ms mientras Rayon escanea en paralelo
    let reporter = std::thread::spawn(move || {
        while !reporter_done.load(Ordering::Relaxed) {
            let cur = reporter_counters
                .current_path
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let _ = reporter_tx.send(ScanProgressEvent {
                scan_id: reporter_scan_id.clone(),
                root_path: reporter_root.clone(),
                files_scanned: reporter_counters.files.load(Ordering::Relaxed),
                dirs_scanned: reporter_counters.dirs.load(Ordering::Relaxed),
                bytes_scanned: reporter_counters.bytes.load(Ordering::Relaxed),
                current_path: cur,
                elapsed_ms: start.elapsed().as_millis() as u64,
                finished: false,
                cancelled: false,
                error: None,
            });
            std::thread::sleep(Duration::from_millis(120));
        }
    });

    let result = scan_recursive(&root, &counters);
    done_flag.store(true, Ordering::Relaxed);
    let _ = reporter.join();

    let was_cancelled = cancelled.load(Ordering::Relaxed);
    let elapsed_ms = start.elapsed().as_millis() as u64;

    match result {
        Some(tree) if !was_cancelled => {
            let _ = tx.send(ScanProgressEvent {
                scan_id,
                root_path: normalized,
                files_scanned: tree.file_count,
                dirs_scanned: tree.dir_count,
                bytes_scanned: tree.size,
                current_path: String::new(),
                elapsed_ms,
                finished: true,
                cancelled: false,
                error: None,
            });
            Ok(tree)
        }
        _ => {
            let _ = tx.send(ScanProgressEvent {
                scan_id,
                root_path: normalized,
                files_scanned: counters.files.load(Ordering::Relaxed),
                dirs_scanned: counters.dirs.load(Ordering::Relaxed),
                bytes_scanned: counters.bytes.load(Ordering::Relaxed),
                current_path: String::new(),
                elapsed_ms,
                finished: true,
                cancelled: true,
                error: Some("Escaneo cancelado por el usuario.".to_string()),
            });
            Err("Escaneo cancelado por el usuario.".to_string())
        }
    }
}

/// Busca un subnodo por su ruta dentro del árbol escaneado y construye la miga de pan (breadcrumbs).
fn find_node_with_breadcrumbs<'a>(
    node: &'a FileNode,
    target_path: &str,
    trail: &mut Vec<BreadcrumbItem>,
) -> Option<&'a FileNode> {
    trail.push(BreadcrumbItem {
        name: node.name.clone(),
        path: node.path.clone(),
    });

    if normalize_cmp(&node.path) == normalize_cmp(target_path) {
        return Some(node);
    }

    for child in &node.children {
        if child.is_dir {
            let child_norm = normalize_cmp(&child.path);
            let target_norm = normalize_cmp(target_path);
            if target_norm == child_norm || target_norm.starts_with(&format!("{}\\", child_norm)) {
                if let Some(found) = find_node_with_breadcrumbs(child, target_path, trail) {
                    return Some(found);
                }
            }
        }
    }

    trail.pop();
    None
}

fn normalize_cmp(p: &str) -> String {
    let s = p.trim().replace('/', "\\").to_ascii_lowercase();
    if s.len() > 3 {
        s.trim_end_matches('\\').to_string()
    } else {
        s
    }
}

/// Recolecta estadísticas agregadas por extensión de archivo dentro del subárbol actual.
fn collect_extensions(node: &FileNode, map: &mut HashMap<String, (u64, u64)>) {
    if !node.is_dir {
        let key = if node.extension.is_empty() {
            "(sin ext)".to_string()
        } else {
            format!(".{}", node.extension)
        };
        let entry = map.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(node.size);
        entry.1 = entry.1.saturating_add(node.file_count);
        return;
    }
    for child in &node.children {
        collect_extensions(child, map);
    }
}

// ============================================================================
// Motor limpio de Squarified Treemap (Bruls, Huizing & van Wijk, 2000)
// ============================================================================

struct LayoutItem<'a> {
    node: &'a FileNode,
    area: f64,
}

fn worst_aspect_ratio(row: &[LayoutItem<'_>], side: f64) -> f64 {
    if row.is_empty() || side <= 0.0 {
        return f64::INFINITY;
    }
    let sum: f64 = row.iter().map(|i| i.area).sum();
    if sum <= 0.0 {
        return f64::INFINITY;
    }
    let mut r_min = f64::INFINITY;
    let mut r_max = 0.0f64;
    for item in row {
        if item.area > 0.0 {
            if item.area < r_min {
                r_min = item.area;
            }
            if item.area > r_max {
                r_max = item.area;
            }
        }
    }
    let side_sq = side * side;
    let sum_sq = sum * sum;
    let a = (side_sq * r_max) / sum_sq;
    let b = sum_sq / (side_sq * r_min);
    a.max(b)
}

fn layout_row(
    row: &[LayoutItem<'_>],
    rect: &mut (f64, f64, f64, f64),
    parent_size: u64,
    out: &mut Vec<TreemapRect>,
) {
    let (x, y, w, h) = *rect;
    let row_area: f64 = row.iter().map(|i| i.area).sum();
    if row_area <= 0.0 || w <= 0.0 || h <= 0.0 {
        return;
    }

    // Colocar la fila a lo largo del lado más corto del rectángulo restante
    if w >= h {
        let col_w = (row_area / h).min(w);
        let mut cy = y;
        for item in row {
            let item_h = if col_w > 0.0 { item.area / col_w } else { 0.0 };
            let pct = if parent_size > 0 {
                (item.node.size as f64 / parent_size as f64) * 100.0
            } else {
                0.0
            };
            out.push(TreemapRect {
                x,
                y: cy,
                w: col_w,
                h: item_h,
                name: item.node.name.clone(),
                path: item.node.path.clone(),
                size: item.node.size,
                is_dir: item.node.is_dir,
                file_count: item.node.file_count,
                extension: item.node.extension.clone(),
                color: color_for_item(item.node.is_dir, &item.node.extension, &item.node.name),
                percent: pct,
            });
            cy += item_h;
        }
        rect.0 += col_w;
        rect.2 = (w - col_w).max(0.0);
    } else {
        let row_h = (row_area / w).min(h);
        let mut cx = x;
        for item in row {
            let item_w = if row_h > 0.0 { item.area / row_h } else { 0.0 };
            let pct = if parent_size > 0 {
                (item.node.size as f64 / parent_size as f64) * 100.0
            } else {
                0.0
            };
            out.push(TreemapRect {
                x: cx,
                y,
                w: item_w,
                h: row_h,
                name: item.node.name.clone(),
                path: item.node.path.clone(),
                size: item.node.size,
                is_dir: item.node.is_dir,
                file_count: item.node.file_count,
                extension: item.node.extension.clone(),
                color: color_for_item(item.node.is_dir, &item.node.extension, &item.node.name),
                percent: pct,
            });
            cx += item_w;
        }
        rect.1 += row_h;
        rect.3 = (h - row_h).max(0.0);
    }
}

/// Calcula los rectángulos del Squarified Treemap para los hijos directos de `node`.
pub fn compute_squarified_treemap(node: &FileNode, width: f64, height: f64) -> Vec<TreemapRect> {
    let total_area = width * height;
    if total_area <= 0.0 || node.size == 0 || node.children.is_empty() {
        return Vec::new();
    }

    // Filtrar elementos visibles (hasta 120 bloques mayores para mantener un mapa nítido)
    let visible: Vec<&FileNode> = node
        .children
        .iter()
        .filter(|c| c.size > 0)
        .take(120)
        .collect();

    let visible_sum: u64 = visible.iter().map(|c| c.size).sum();
    if visible_sum == 0 {
        return Vec::new();
    }

    let items: Vec<LayoutItem<'_>> = visible
        .into_iter()
        .map(|child| LayoutItem {
            node: child,
            area: (child.size as f64 / visible_sum as f64) * total_area,
        })
        .collect();

    let mut rect = (0.0f64, 0.0f64, width, height);
    let mut out = Vec::with_capacity(items.len());
    let mut row: Vec<LayoutItem<'_>> = Vec::new();

    for item in items {
        let short_side = rect.2.min(rect.3);
        if row.is_empty() {
            row.push(item);
            continue;
        }

        let current_worst = worst_aspect_ratio(&row, short_side);
        row.push(item);
        let new_worst = worst_aspect_ratio(&row, short_side);

        if new_worst > current_worst {
            let popped = row.pop().unwrap();
            layout_row(&row, &mut rect, node.size, &mut out);
            row.clear();
            row.push(popped);
        }
    }

    if !row.is_empty() {
        layout_row(&row, &mut rect, node.size, &mut out);
    }

    out
}

/// Construye la vista completa (treemap + top hijos + extensiones + breadcrumbs) para una ruta dentro del árbol.
pub fn build_view(
    root: &FileNode,
    target_path: Option<&str>,
    width: f64,
    height: f64,
) -> AnalyzeViewResponse {
    let mut breadcrumbs = Vec::new();
    let current = match target_path {
        Some(p) if !p.trim().is_empty() => {
            find_node_with_breadcrumbs(root, p, &mut breadcrumbs).unwrap_or_else(|| {
                breadcrumbs.clear();
                breadcrumbs.push(BreadcrumbItem {
                    name: root.name.clone(),
                    path: root.path.clone(),
                });
                root
            })
        }
        _ => {
            breadcrumbs.push(BreadcrumbItem {
                name: root.name.clone(),
                path: root.path.clone(),
            });
            root
        }
    };

    let rects = compute_squarified_treemap(current, width.max(200.0), height.max(150.0));

    let top_children: Vec<ChildSummary> = current
        .children
        .iter()
        .filter(|c| c.size > 0)
        .take(35)
        .map(|c| {
            let pct = if current.size > 0 {
                (c.size as f64 / current.size as f64) * 100.0
            } else {
                0.0
            };
            ChildSummary {
                name: c.name.clone(),
                path: c.path.clone(),
                size: c.size,
                is_dir: c.is_dir,
                file_count: c.file_count,
                dir_count: c.dir_count,
                extension: c.extension.clone(),
                color: color_for_item(c.is_dir, &c.extension, &c.name),
                percent: pct,
            }
        })
        .collect();

    let mut ext_map: HashMap<String, (u64, u64)> = HashMap::new();
    collect_extensions(current, &mut ext_map);
    let mut ext_vec: Vec<(String, u64, u64)> = ext_map
        .into_iter()
        .map(|(k, (sz, cnt))| (k, sz, cnt))
        .collect();
    ext_vec.sort_unstable_by(|a, b| b.1.cmp(&a.1));

    let extensions: Vec<ExtensionStat> = ext_vec
        .into_iter()
        .take(10)
        .map(|(ext, size, count)| {
            let clean_ext = ext.trim_start_matches('.');
            let pct = if current.size > 0 {
                (size as f64 / current.size as f64) * 100.0
            } else {
                0.0
            };
            ExtensionStat {
                color: color_for_item(false, clean_ext, &ext),
                extension: ext,
                size,
                count,
                percent: pct,
            }
        })
        .collect();

    AnalyzeViewResponse {
        root_path: root.path.clone(),
        current_path: current.path.clone(),
        current_name: current.name.clone(),
        total_size: current.size,
        file_count: current.file_count,
        dir_count: current.dir_count,
        breadcrumbs,
        rects,
        top_children,
        extensions,
    }
}
