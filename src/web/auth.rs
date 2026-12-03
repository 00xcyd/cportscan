use axum::http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{extract::State, Json, Router};
use bcrypt::{hash, verify, DEFAULT_COST};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use super::{error, ApiError, ApiResult, SharedState};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Claims {
    pub id: i64,
    pub username: String,
    pub email: String,
    pub exp: usize,
}

pub fn sign(state: &SharedState, id: i64, username: &str, email: &str) -> Result<String, ApiError> {
    let exp = (Utc::now() + Duration::days(7)).timestamp() as usize;
    let claims = Claims {
        id,
        username: username.to_owned(),
        email: email.to_owned(),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(state.config.jwt_secret.as_bytes()),
    )
    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Could not create token"))
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

pub fn optional_user(state: &SharedState, headers: &HeaderMap) -> Option<Claims> {
    let token = bearer(headers)?;
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.config.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .ok()
    .map(|data| data.claims)
}

pub fn require_user(state: &SharedState, headers: &HeaderMap) -> Result<Claims, ApiError> {
    let token =
        bearer(headers).ok_or_else(|| error(StatusCode::UNAUTHORIZED, "No token provided"))?;
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.config.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .map(|data| data.claims)
    .map_err(|_| error(StatusCode::FORBIDDEN, "Invalid or expired token"))
}

pub fn router() -> Router<SharedState> {
    Router::new()
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/me", get(me))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    username: String,
    email: String,
    password: String,
    #[serde(rename = "confirmPassword")]
    confirm_password: String,
}

async fn register(
    State(state): State<SharedState>,
    Json(body): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if !state.config.allow_registration {
        return Err(error(StatusCode::FORBIDDEN, "Registration is disabled"));
    }

    let username = body.username.trim().to_owned();
    let email = body.email.trim().to_owned();
    if username.is_empty() || email.is_empty() || body.password.is_empty() {
        return Err(error(StatusCode::BAD_REQUEST, "All fields are required"));
    }
    if body.password != body.confirm_password {
        return Err(error(StatusCode::BAD_REQUEST, "Passwords do not match"));
    }
    if body.password.len() < 6 {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Password must be at least 6 characters",
        ));
    }
    let at = email.find('@');
    if at.is_none() || !email[at.unwrap() + 1..].contains('.') {
        return Err(error(StatusCode::BAD_REQUEST, "Invalid email format"));
    }

    let existing = sqlx::query("SELECT id FROM users WHERE username = ? OR email = ?")
        .bind(&username)
        .bind(&email)
        .fetch_optional(&state.pool)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    if existing.is_some() {
        return Err(error(
            StatusCode::CONFLICT,
            "Username or email already exists",
        ));
    }

    let password = body.password;
    let password_hash = tokio::task::spawn_blocking(move || hash(password, DEFAULT_COST))
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let result = sqlx::query("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)")
        .bind(&username)
        .bind(&email)
        .bind(&password_hash)
        .execute(&state.pool)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    let id = result.last_insert_rowid();
    let token = sign(&state, id, &username, &email)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "message": "User registered successfully",
            "token": token,
            "user": { "id": id, "username": username, "email": email }
        })),
    ))
}

#[derive(Deserialize)]
pub struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    State(state): State<SharedState>,
    Json(body): Json<LoginRequest>,
) -> ApiResult<Json<Value>> {
    if body.username.trim().is_empty() || body.password.is_empty() {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "Username and password are required",
        ));
    }

    let row = sqlx::query(
        "SELECT id, username, email, password_hash, is_active FROM users WHERE username = ?",
    )
    .bind(body.username.trim())
    .fetch_optional(&state.pool)
    .await
    .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let Some(row) = row else {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password",
        ));
    };

    let id: i64 = row.get("id");
    let username: String = row.get("username");
    let email: String = row.get("email");
    let password_hash: String = row.get("password_hash");
    let active = row.try_get::<i64, _>("is_active").unwrap_or(1) != 0;

    let password = body.password;
    let valid = tokio::task::spawn_blocking(move || verify(password, &password_hash))
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?
        .unwrap_or(false);
    if !valid {
        return Err(error(
            StatusCode::UNAUTHORIZED,
            "Invalid username or password",
        ));
    }
    if !active {
        return Err(error(StatusCode::FORBIDDEN, "Account is inactive"));
    }

    sqlx::query("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(id)
        .execute(&state.pool)
        .await
        .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let token = sign(&state, id, &username, &email)?;
    Ok(Json(json!({
        "message": "Login successful",
        "token": token,
        "user": { "id": id, "username": username, "email": email }
    })))
}

async fn me(State(state): State<SharedState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let claims = require_user(&state, &headers)?;
    let row =
        sqlx::query("SELECT id, username, email, created_at, last_login FROM users WHERE id = ?")
            .bind(claims.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|err| error(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;

    let Some(row) = row else {
        return Err(error(StatusCode::NOT_FOUND, "User not found"));
    };

    Ok(Json(json!({
        "id": row.get::<i64, _>("id"),
        "username": row.get::<String, _>("username"),
        "email": row.get::<String, _>("email"),
        "created_at": row.try_get::<String, _>("created_at").ok(),
        "last_login": row.try_get::<String, _>("last_login").ok(),
    })))
}
