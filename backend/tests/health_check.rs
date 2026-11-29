use std::io::{self, Write};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::middleware;
use axum::routing::get;
use http_body_util::BodyExt;
use securevault_backend::app::build_router;
use securevault_backend::config::{AppEnv, Settings};
use securevault_backend::database::pool::{connect_lazy_pool, connect_pool, run_migrations};
use securevault_backend::middleware::error_envelope::normalize_middleware_error_response;
use securevault_backend::middleware::request_id::parse_valid_request_id;
use securevault_backend::state::AppState;
use serde_json::Value;
use tower::ServiceExt;
use tower_http::timeout::TimeoutLayer;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::MakeWriter;

fn test_settings(body_limit_bytes: usize, database_url: &str) -> Settings {
    Settings {
        app_env: AppEnv::Development,
        host: "127.0.0.1".parse().expect("valid IP"),
        port: 3000,
        allowed_origin: "http://localhost:5173".to_owned(),
        cookie_secure: false,
        rust_log: "info".to_owned(),
        request_body_limit_bytes: body_limit_bytes,
        request_timeout_secs: 30,
        database_url: database_url.to_owned(),
        jwt_secret: "test_jwt_secret_with_at_least_32_characters_012345".to_owned(),
        jwt_issuer: "securevault".to_owned(),
        jwt_audience: "securevault-web".to_owned(),
        session_ttl_seconds: 3600,
        csrf_hmac_secret: "test_csrf_secret_with_at_least_32_characters_67890".to_owned(),
    }
}

fn lazy_test_state(body_limit_bytes: usize) -> AppState {
    let settings = test_settings(
        body_limit_bytes,
        "postgres://securevault_app:secret_never_leaked@127.0.0.1:59999/securevault_db",
    );
    let pool = connect_lazy_pool(&settings.database_url, 1).expect("lazy pool builds");
    AppState::try_new(settings, pool).expect("lazy state builds")
}

static CAPTURED_LOGS: OnceLock<Arc<Mutex<Option<Vec<u8>>>>> = OnceLock::new();
static TRACING_INIT: OnceLock<()> = OnceLock::new();

#[derive(Clone, Copy)]
struct GlobalTestMakeWriter;

struct GlobalTestWriter {
    target: Arc<Mutex<Option<Vec<u8>>>>,
}

impl Write for GlobalTestWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut guard) = self.target.lock()
            && let Some(vec) = guard.as_mut()
        {
            vec.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for GlobalTestMakeWriter {
    type Writer = GlobalTestWriter;

    fn make_writer(&'a self) -> Self::Writer {
        let target = CAPTURED_LOGS
            .get_or_init(|| Arc::new(Mutex::new(None)))
            .clone();
        GlobalTestWriter { target }
    }
}

fn ensure_global_test_tracing() -> Arc<Mutex<Option<Vec<u8>>>> {
    let buf = CAPTURED_LOGS
        .get_or_init(|| Arc::new(Mutex::new(None)))
        .clone();
    TRACING_INIT.get_or_init(|| {
        let subscriber = fmt()
            .with_writer(GlobalTestMakeWriter)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
    buf
}

#[tokio::test]
async fn root_health_remains_ok_even_when_database_is_unreachable() {
    let app = build_router(lazy_test_state(65_536)).expect("router builds");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        response
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        response
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let req_id = response
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("x-request-id response header present");
    assert!(parse_valid_request_id(req_id).is_some());

    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(json["success"], true);
    assert_eq!(json["data"]["status"], "ok");
    assert_eq!(json["data"]["service"], "securevault-backend");
}

#[tokio::test]
async fn api_v1_health_returns_503_without_leaking_details_when_db_unreachable() {
    let app = build_router(lazy_test_state(65_536)).expect("router builds");

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get("x-request-id").is_some());

    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(json["success"], false);
    assert_eq!(json["error"]["code"], "SERVICE_UNAVAILABLE");
    assert_eq!(json["error"]["message"], "Database readiness check failed");
    assert!(!json.to_string().contains("secret_never_leaked"));
    assert!(!json.to_string().contains("59999"));
}

#[tokio::test]
async fn api_v1_health_reports_ok_with_live_postgres_and_migrations() {
    let settings = Settings::from_env().expect("valid .env settings for live DB test");
    let pool = connect_pool(&settings.database_url)
        .await
        .expect("live postgres pool connects");
    run_migrations(&pool)
        .await
        .expect("migrations succeed before readiness check");

    let app = build_router(AppState::try_new(settings, pool.clone()).expect("state builds"))
        .expect("router builds");
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(json["success"], true);
    assert_eq!(json["data"]["status"], "ok");
    assert_eq!(json["data"]["service"], "securevault-backend");
    assert_eq!(json["data"]["database"], "ok");

    pool.close().await;
}

#[tokio::test]
async fn request_id_preserves_valid_uuid_and_replaces_untrusted_values() {
    let app = build_router(lazy_test_state(65_536)).expect("router builds");

    let valid_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("x-request-id", valid_uuid)
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(
        ok_resp
            .headers()
            .get("x-request-id")
            .and_then(|v| v.to_str().ok()),
        Some(valid_uuid)
    );

    let untrusted = "not-a-valid-uuid-or-injection";
    let replaced_resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .header("x-request-id", untrusted)
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    let returned = replaced_resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("replacement x-request-id present");
    assert_ne!(returned, untrusted);
    assert!(parse_valid_request_id(returned).is_some());
}

#[tokio::test]
async fn unknown_routes_return_standard_not_found_envelope_with_request_id() {
    let app = build_router(lazy_test_state(65_536)).expect("router builds");

    for uri in ["/nonexistent", "/api/v1/nonexistent"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request builds"),
            )
            .await
            .expect("service responds");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers().get("x-request-id").is_some());

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body collects")
            .to_bytes();
        let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        assert_eq!(json["success"], false);
        assert_eq!(json["error"]["code"], "NOT_FOUND");
    }
}

#[tokio::test]
async fn oversized_request_returns_json_payload_too_large_envelope() {
    let app = build_router(lazy_test_state(1024)).expect("router builds");
    let oversized_body = vec![b'a'; 2048];

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/health")
                .header(CONTENT_LENGTH, oversized_body.len())
                .body(Body::from(oversized_body))
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(response.headers().get("x-request-id").is_some());
    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(json["success"], false);
    assert_eq!(json["error"]["code"], "PAYLOAD_TOO_LARGE");
}

#[tokio::test]
async fn timeout_middleware_normalizes_to_json_request_timeout_envelope() {
    let app = Router::new()
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                "done"
            }),
        )
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_millis(15),
        ))
        .layer(middleware::from_fn(normalize_middleware_error_response));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/slow")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(json["success"], false);
    assert_eq!(json["error"]["code"], "REQUEST_TIMEOUT");
}

#[tokio::test]
async fn request_logs_include_request_id_and_omit_sensitive_headers_and_query_params() {
    let buffer = ensure_global_test_tracing();
    {
        let mut guard = buffer.lock().expect("log lock");
        *guard = Some(Vec::new());
    }

    let app = build_router(lazy_test_state(65_536)).expect("router builds");
    let req_id = "11111111-2222-4333-8444-555555555555";

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health?secret_query_param=topsecret999")
                .header("x-request-id", req_id)
                .header(AUTHORIZATION, "Bearer super-secret-jwt-value")
                .header(COOKIE, "sv_session=super-secret-cookie-value")
                .header("x-csrf-token", "super-secret-csrf-value")
                .body(Body::empty())
                .expect("request builds"),
        )
        .await
        .expect("service responds");

    assert_eq!(response.status(), StatusCode::OK);

    let logged = {
        let mut guard = buffer.lock().expect("log lock");
        let bytes = guard.take().unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    };

    assert!(
        logged.contains(req_id),
        "log output must record request_id: {logged}"
    );
    assert!(logged.contains("/health"), "log must include path");
    assert!(!logged.contains("super-secret-jwt-value"));
    assert!(!logged.contains("super-secret-cookie-value"));
    assert!(!logged.contains("super-secret-csrf-value"));
    assert!(!logged.contains("topsecret999"));
}
