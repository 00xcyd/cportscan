pub mod auth;
pub mod db;
pub mod scans;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use tokio::sync::{broadcast, Mutex};
use tower_http::cors::CorsLayer;
use tower_http::services::ServeDir;

pub type ApiError = (StatusCode, Json<Value>);
pub type ApiResult<T> = Result<T, ApiError>;
pub type SharedState = Arc<AppState>;

#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    pub db_path: String,
    pub jwt_secret: String,
    pub allow_registration: bool,
    pub max_ports: usize,
    pub max_concurrent_scans: usize,
    pub scan_timeout: Duration,
    pub rate_limit_scans_per_hour: usize,
}

impl Config {
    pub fn from_env() -> Self {
        let allow_registration = std::env::var("ALLOW_REGISTRATION")
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            port: env_parse("PORT", 3000),
            db_path: std::env::var("DB_PATH").unwrap_or_else(|_| "./data/cportscan.db".into()),
            jwt_secret: std::env::var("JWT_SECRET")
                .unwrap_or_else(|_| "change-me-in-production".into()),
            allow_registration,
            max_ports: env_parse("MAX_PORTS", 1000),
            max_concurrent_scans: env_parse("MAX_CONCURRENT_SCANS", 5),
            scan_timeout: Duration::from_millis(env_parse("SCAN_TIMEOUT", 1000)),
            rate_limit_scans_per_hour: env_parse("RATE_LIMIT_SCANS_PER_HOUR", 20),
        }
    }
}

fn env_parse<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

pub struct AppState {
    pub config: Config,
    pub pool: SqlitePool,
    pub events: broadcast::Sender<Value>,
    pub rate_limits: Mutex<HashMap<String, Vec<Instant>>>,
    active_scans: AtomicUsize,
}

impl AppState {
    pub fn try_start_scan(&self) -> bool {
        let current = self.active_scans.fetch_add(1, Ordering::SeqCst);
        if current >= self.config.max_concurrent_scans {
            self.active_scans.fetch_sub(1, Ordering::SeqCst);
            false
        } else {
            true
        }
    }

    pub fn finish_scan(&self) {
        self.active_scans.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn error(status: StatusCode, message: impl Into<String>) -> ApiError {
    (status, Json(json!({ "error": message.into() })))
}

/// Boot the Axum service. The Docker image runs this as its only process.
pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cportscan=info,tower_http=info".into()),
        )
        .try_init();

    let config = Config::from_env();
    let pool = db::connect(&config.db_path)
        .await
        .map_err(std::io::Error::other)?;
    db::migrate(&pool).await?;

    let (events, _) = broadcast::channel(2048);
    let state = Arc::new(AppState {
        config: config.clone(),
        pool,
        events,
        rate_limits: Mutex::new(HashMap::new()),
        active_scans: AtomicUsize::new(0),
    });

    let app = Router::new()
        .route("/api/health", get(health))
        .nest("/api/auth", auth::router())
        .nest("/api/scans", scans::router())
        .route("/ws/:scan_id", get(scans::ws_handler))
        .fallback_service(ServeDir::new("public"))
        .layer(CorsLayer::permissive())
        .layer(middleware::from_fn(security_headers))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("cportscan listening on http://{addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "version": "2.0.0"
    }))
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    response
}
