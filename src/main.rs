mod circl;
mod kev;

use axum::{
    extract::Query,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use tokio::signal;
use tower_http::{cors::CorsLayer, services::ServeDir};

static ROBOTS_TXT: &str = include_str!("../robots.txt");
static SECURITY_TXT: &str = include_str!("../security.txt");

#[derive(Deserialize)]
struct CveQuery {
    cve: Option<String>,
}

fn validate_cve(raw: Option<String>) -> Result<String, (StatusCode, serde_json::Value)> {
    let raw = match raw {
        Some(v) => v.trim().to_uppercase(),
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                json!({ "error": "missing_cve_parameter" }),
            ))
        }
    };
    // CVE-YYYY-NNNN (4+ digits after the year)
    let parts: Vec<&str> = raw.split('-').collect();
    let ok = parts.len() == 3
        && parts[0] == "CVE"
        && parts[1].len() == 4
        && parts[1].chars().all(|c| c.is_ascii_digit())
        && parts[2].len() >= 4
        && parts[2].chars().all(|c| c.is_ascii_digit());

    if !ok {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_cve_format" }),
        ));
    }
    Ok(raw)
}

async fn robots() -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], ROBOTS_TXT).into_response()
}

async fn security() -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], SECURITY_TXT).into_response()
}

async fn circl_proxy(Query(q): Query<CveQuery>) -> Response {
    let cve = match validate_cve(q.cve) {
        Ok(c) => c,
        Err((status, body)) => return (status, axum::Json(body)).into_response(),
    };

    match circl::fetch(&cve).await {
        Ok((status, body)) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, axum::Json(body)).into_response()
        }
        Err(e) => {
            eprintln!("circl upstream error: {e:#}");
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(json!({ "error": "upstream_failure", "detail": e.to_string() })),
            )
                .into_response()
        }
    }
}

async fn kev_proxy(Query(q): Query<CveQuery>) -> Response {
    let cve = match validate_cve(q.cve) {
        Ok(c) => c,
        Err((status, body)) => return (status, axum::Json(body)).into_response(),
    };

    match kev::fetch_exists(&cve).await {
        Ok((status, body)) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, axum::Json(body)).into_response()
        }
        Err(e) => {
            eprintln!("kev exists error: {e:#}");
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(json!({ "error": "upstream_failure", "detail": e.to_string() })),
            )
                .into_response()
        }
    }
}

async fn kev_details_proxy(Query(q): Query<CveQuery>) -> Response {
    let cve = match validate_cve(q.cve) {
        Ok(c) => c,
        Err((status, body)) => return (status, axum::Json(body)).into_response(),
    };

    match kev::fetch_details(&cve).await {
        Ok((status, body)) => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, axum::Json(body)).into_response()
        }
        Err(e) => {
            eprintln!("kev details error: {e:#}");
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(json!({ "error": "upstream_failure", "detail": e.to_string() })),
            )
                .into_response()
        }
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cors = CorsLayer::new().allow_origin(tower_http::cors::Any);

    let static_dir = std::env::var("STATIC_DIR").unwrap_or_else(|_| "static".to_string());

    // ServeDir handles /index.html, /keyword.html, /results.html, /styles/*, /js/*, /assets/*
    let app = Router::new()
        .route("/api/circl_proxy", get(circl_proxy))
        .route("/api/kev_proxy", get(kev_proxy))
        .route("/api/kev_details_proxy", get(kev_details_proxy))
        .route("/api/health", get(health))
        .route("/robots.txt", get(robots))
        .route("/security.txt", get(security))
        .route("/.well-known/security.txt", get(security))
        .route("/.well-known/robots.txt", get(robots))
        .fallback_service(ServeDir::new(static_dir))
        .layer(cors);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(80);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    println!("Listening on {addr}");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}
