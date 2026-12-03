use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::Row;
use tokio::time::Duration;
use uuid::Uuid;

use super::{auth, error, ApiError, ApiResult, SharedState};
use crate::scanner;

const BLOCKED_PORTS: [u16; 9] = [1, 20, 21, 22, 23, 25, 53, 67, 68];
const BLOCKED_HOSTS: [&str; 4] = ["127.0.0.1", "localhost", "0.0.0.0", "::1"];

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/scan", post(start_scan))
        .route("/scan/batch", post(start_batch))
        .route("/scan/:scan_id", get(get_scan))
        .route("/history", get(history))
        .route("/all", get(all_scans))
}

#[derive(Deserialize)]
pub struct ScanRequest {
    hostname: String,
    #[serde(rename = "startPort")]
    start_port: i64,
    #[serde(rename = "endPort")]
    end_port: i64,
}

#[derive(Deserialize)]
pub struct BatchRequest {
    targets: Vec<String>,
    #[serde(rename = "startPort")]
    start_port: i64,
    #[serde(rename = "endPort")]
    end_port: i64,
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    page: Option<i64>,
    limit: Option<i64>,
}

fn valid_hostname(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
}

fn blocked_host(host: &str) -> bool {
    BLOCKED_HOSTS
        .iter()
        .any(|blocked| host.eq_ignore_ascii_case(blocked))
}

fn port_range(start: i64, end: i64, max_ports: usize) -> Result<Vec<u16>, ApiError> {
    let start = start.clamp(1, 65535);
    let end = end.clamp(1, 65535);
    if start > end {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Start port must be lower than end port",
        ));
    }
    if (end - start + 1) as usize > max_ports {
        return Err(error(
            StatusCode::BAD_REQUEST,
            format!("Port range exceeds maximum of {max_ports} ports"),
        ));
    }
    Ok((start..=end)
        .filter(|port| !BLOCKED_PORTS.contains(&(*port as u16)))
        .map(|port| port as u16)
        .collect())
}

async fn allow_scan(state: &SharedState, client_id: &str) -> bool {
    let mut limits = state.rate_limits.lock().await;
    let now = Instant::now();
    let window = Duration::from_secs(3600);
    let times = limits.entry(client_id.to_owned()).or_default();
    times.retain(|stamp| now.duration_since(*stamp) < window);
    if times.len() >= state.config.rate_limit_scans_per_hour {
        return false;
    }
    times.push(now);
    true
}

fn client_id(user: Option<&auth::Claims>, addr: SocketAddr) -> String {
    user.map(|claims| format!("user:{}", claims.id))
        .unwrap_or_else(|| format!("ip:{}", addr.ip()))
}

async fn insert_scan(
    state: &SharedState,
    id: &str,
    user_id: Option<i64>,
    hostname: &str,
    start_port: i64,
    end_port: i64,
    total_ports: usize,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO scans (id, user_id, hostname, start_port, end_port, total_ports_count, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(user_id)
    .bind(hostname)
    .bind(start_port)
    .bind(end_port)
    .bind(total_ports as i64)
    .bind(Utc::now().to_rfc3339())
    .execute(&state.pool)
    .await
    .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    Ok(())
}

async fn start_scan(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<ScanRequest>,
) -> ApiResult<Json<Value>> {
    let hostname = body.hostname.trim().to_owned();
    if !valid_hostname(&hostname) {
        return Err(error(StatusCode::BAD_REQUEST, "Invalid hostname format"));
    }
    if blocked_host(&hostname) {
        return Err(error(
            StatusCode::FORBIDDEN,
            "Scanning this address is not permitted",
        ));
    }

    let user = auth::optional_user(&state, &headers);
    if !allow_scan(&state, &client_id(user.as_ref(), addr)).await {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "Rate limit exceeded. Max {} scans per hour.",
                state.config.rate_limit_scans_per_hour
            ),
        ));
    }

    let ports = port_range(body.start_port, body.end_port, state.config.max_ports)?;
    if !state.try_start_scan() {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server busy. Too many concurrent scans.",
        ));
    }

    let scan_id = Uuid::new_v4().to_string();
    if let Err(err) = insert_scan(
        &state,
        &scan_id,
        user.as_ref().map(|claims| claims.id),
        &hostname,
        body.start_port,
        body.end_port,
        ports.len(),
    )
    .await
    {
        state.finish_scan();
        return Err(err);
    }

    let task_state = state.clone();
    let task_id = scan_id.clone();
    let task_host = hostname.clone();
    tokio::spawn(async move {
        perform_scan(task_state, task_id, task_host, ports).await;
    });

    Ok(Json(json!({
        "scanId": scan_id,
        "status": "initiated",
        "message": "Scan started"
    })))
}

async fn start_batch(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<BatchRequest>,
) -> ApiResult<Json<Value>> {
    let user = auth::require_user(&state, &headers)?;
    if body.targets.is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "targets must be a non-empty array",
        ));
    }
    if body.targets.len() > 10 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Maximum 10 targets per batch",
        ));
    }
    if !allow_scan(&state, &client_id(Some(&user), addr)).await {
        return Err(error(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded"));
    }

    let mut scan_ids = Vec::new();
    for hostname in body.targets {
        let hostname = hostname.trim().to_owned();
        if !valid_hostname(&hostname) || blocked_host(&hostname) {
            continue;
        }
        let ports = match port_range(body.start_port, body.end_port, state.config.max_ports) {
            Ok(ports) => ports,
            Err(_) => continue,
        };
        if !state.try_start_scan() {
            break;
        }

        let scan_id = Uuid::new_v4().to_string();
        if let Err(err) = insert_scan(
            &state,
            &scan_id,
            Some(user.id),
            &hostname,
            body.start_port,
            body.end_port,
            ports.len(),
        )
        .await
        {
            state.finish_scan();
            return Err(err);
        }

        let task_state = state.clone();
        let task_id = scan_id.clone();
        let task_host = hostname.clone();
        tokio::spawn(async move {
            perform_scan(task_state, task_id, task_host, ports).await;
        });
        scan_ids.push(scan_id);
    }

    Ok(Json(json!({
        "scanIds": scan_ids,
        "message": format!("{} scans initiated", scan_ids.len())
    })))
}

async fn get_scan(
    State(state): State<SharedState>,
    Path(scan_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let scan = sqlx::query("SELECT * FROM scans WHERE id = ?")
        .bind(&scan_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let Some(scan) = scan else {
        return Err(error(StatusCode::NOT_FOUND, "Scan not found"));
    };

    let rows =
        sqlx::query("SELECT port, status FROM scan_results WHERE scan_id = ? ORDER BY port ASC")
            .bind(&scan_id)
            .fetch_all(&state.pool)
            .await
            .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let results: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "port": row.get::<i64, _>("port"),
                "status": row.get::<String, _>("status"),
            })
        })
        .collect();

    let start_port: i64 = scan.get("start_port");
    let end_port: i64 = scan.get("end_port");
    let scan_time: Option<f64> = scan.try_get("scan_time_seconds").ok();
    let completed_at: Option<String> = scan.try_get("completed_at").ok();
    let error_message: Option<String> = scan.try_get("error_message").ok();

    Ok(Json(json!({
        "id": scan.get::<String, _>("id"),
        "hostname": scan.get::<String, _>("hostname"),
        "status": scan.get::<String, _>("status"),
        "progress": scan.get::<i64, _>("progress"),
        "portRange": format!("{start_port}-{end_port}"),
        "results": results,
        "openPortsCount": scan.get::<i64, _>("open_ports_count"),
        "totalPortsCount": scan.get::<i64, _>("total_ports_count"),
        "scanTimeSeconds": scan_time,
        "createdAt": scan.get::<String, _>("created_at"),
        "completedAt": completed_at,
        "error": error_message,
    })))
}

fn summary(row: &SqliteRow) -> Value {
    let open: i64 = row.get("open_ports_count");
    let total: i64 = row.get("total_ports_count");
    let seconds: Option<f64> = row.try_get("scan_time_seconds").ok();
    json!({
        "id": row.get::<String, _>("id"),
        "hostname": row.get::<String, _>("hostname"),
        "status": row.get::<String, _>("status"),
        "progress": row.get::<i64, _>("progress"),
        "open_ports_count": open,
        "total_ports_count": total,
        "openPortsCount": open,
        "totalPortsCount": total,
        "scan_time_seconds": seconds,
        "scanTimeSeconds": seconds,
        "start_port": row.get::<i64, _>("start_port"),
        "end_port": row.get::<i64, _>("end_port"),
        "created_at": row.try_get::<String, _>("created_at").ok(),
        "completed_at": row.try_get::<String, _>("completed_at").ok(),
    })
}

async fn history(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> ApiResult<Json<Value>> {
    let user = auth::require_user(&state, &headers)?;
    let page = query.page.unwrap_or(1).max(1);
    let limit = query.limit.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * limit;

    let rows = sqlx::query(
        "SELECT id, hostname, status, progress, open_ports_count, total_ports_count,
                scan_time_seconds, start_port, end_port, created_at, completed_at
         FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
    )
    .bind(user.id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let total: i64 = sqlx::query("SELECT COUNT(*) as total FROM scans WHERE user_id = ?")
        .bind(user.id)
        .fetch_one(&state.pool)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .get("total");

    let scans: Vec<Value> = rows.iter().map(summary).collect();
    Ok(Json(json!({
        "scans": scans,
        "pagination": {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total as f64 / limit as f64).ceil() as i64,
        }
    })))
}

async fn all_scans(State(state): State<SharedState>) -> ApiResult<Json<Value>> {
    let rows = sqlx::query(
        "SELECT id, hostname, status, progress, open_ports_count, total_ports_count,
                scan_time_seconds, start_port, end_port, created_at, completed_at
         FROM scans ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    Ok(Json(Value::Array(rows.iter().map(summary).collect())))
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    Path(scan_id): Path<String>,
    State(state): State<SharedState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state, scan_id))
}

async fn handle_socket(mut socket: WebSocket, state: SharedState, scan_id: String) {
    let mut events = state.events.subscribe();
    let subscribed = json!({
        "type": "subscribed",
        "scanId": scan_id,
        "message": "Connected to scan updates"
    });
    if socket
        .send(Message::Text(subscribed.to_string()))
        .await
        .is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            event = events.recv() => {
                match event {
                    Ok(value) => {
                        if value.get("scanId").and_then(Value::as_str) == Some(scan_id.as_str()) {
                            if socket.send(Message::Text(value.to_string())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

async fn perform_scan(state: SharedState, scan_id: String, hostname: String, ports: Vec<u16>) {
    let started = Instant::now();
    let total = ports.len();

    if let Err(err) = sqlx::query("UPDATE scans SET status = 'scanning' WHERE id = ?")
        .bind(&scan_id)
        .execute(&state.pool)
        .await
    {
        fail_scan(&state, &scan_id, &err.to_string()).await;
        return;
    }

    let ip = match scanner::resolve(&hostname).await {
        Ok(ip) => ip,
        Err(err) => {
            fail_scan(&state, &scan_id, &err).await;
            return;
        }
    };

    let timeout = state.config.scan_timeout;
    let mut stream = futures::stream::iter(
        ports
            .into_iter()
            .map(move |port| async move { (port, scanner::scan_port(ip, port, timeout).await) }),
    )
    .buffer_unordered(64);

    let mut open_count: i64 = 0;
    let mut done: usize = 0;
    while let Some((port, open)) = stream.next().await {
        done += 1;
        if open {
            open_count += 1;
        }
        let status = if open { "open" } else { "closed" };
        if let Err(err) =
            sqlx::query("INSERT INTO scan_results (scan_id, port, status) VALUES (?, ?, ?)")
                .bind(&scan_id)
                .bind(port as i64)
                .bind(status)
                .execute(&state.pool)
                .await
        {
            fail_scan(&state, &scan_id, &err.to_string()).await;
            return;
        }

        let progress = ((done * 100) / total.max(1)) as i64;
        if let Err(err) =
            sqlx::query("UPDATE scans SET progress = ?, open_ports_count = ? WHERE id = ?")
                .bind(progress)
                .bind(open_count)
                .bind(&scan_id)
                .execute(&state.pool)
                .await
        {
            fail_scan(&state, &scan_id, &err.to_string()).await;
            return;
        }

        let _ = state.events.send(json!({
            "type": "progress",
            "scanId": scan_id,
            "progress": progress,
            "port": port,
            "portStatus": status,
            "openCount": open_count,
        }));
    }

    let elapsed = started.elapsed().as_secs_f64();
    let completed_at = Utc::now().to_rfc3339();
    if let Err(err) = sqlx::query(
        "UPDATE scans SET status = 'completed', completed_at = ?, scan_time_seconds = ?,
         progress = 100, open_ports_count = ? WHERE id = ?",
    )
    .bind(&completed_at)
    .bind(elapsed)
    .bind(open_count)
    .bind(&scan_id)
    .execute(&state.pool)
    .await
    {
        fail_scan(&state, &scan_id, &err.to_string()).await;
        return;
    }

    let _ = state.events.send(json!({
        "type": "completed",
        "scanId": scan_id,
        "status": "completed",
        "openCount": open_count,
        "scanTimeSeconds": elapsed,
    }));
    state.finish_scan();
}

async fn fail_scan(state: &SharedState, scan_id: &str, message: &str) {
    let _ = sqlx::query("UPDATE scans SET status = 'failed', error_message = ? WHERE id = ?")
        .bind(message)
        .bind(scan_id)
        .execute(&state.pool)
        .await;
    let _ = state.events.send(json!({
        "type": "error",
        "scanId": scan_id,
        "error": message,
    }));
    state.finish_scan();
}
