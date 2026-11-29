use std::collections::HashMap;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use securevault_backend::app::build_router;
use securevault_backend::config::{AdminSeedSettings, Settings};
use securevault_backend::database::pool::{connect_pool, run_migrations};
use securevault_backend::services::auth::seed_admin_account;
use securevault_backend::services::csrf::CSRF_HEADER_NAME;
use securevault_backend::services::password::PasswordService;
use securevault_backend::state::AppState;

const DEV_ORIGIN: &str = "http://localhost:5173";
const TEST_PASSWORD: &str = "StrongTestPass#2026!";

struct AdminTestCtx {
    pool: PgPool,
    app: Router,
    created_users: Vec<Uuid>,
}

impl AdminTestCtx {
    async fn setup() -> Self {
        let settings = Settings::from_env().expect(".env loads");
        let pool = connect_pool(&settings.database_url)
            .await
            .expect("PostgreSQL connects");
        run_migrations(&pool).await.expect("migrations run");
        let state = AppState::try_new(settings, pool.clone()).expect("AppState builds");
        let app = build_router(state).expect("router builds");

        Self {
            pool,
            app,
            created_users: Vec::new(),
        }
    }

    fn track(&mut self, user_id: Uuid) {
        self.created_users.push(user_id);
    }

    async fn cleanup(self) {
        for user_id in self.created_users {
            let _ = sqlx::query("DELETE FROM audit_logs WHERE user_id = $1")
                .bind(user_id)
                .execute(&self.pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&self.pool)
                .await;
        }
        self.pool.close().await;
    }
}

#[derive(Default)]
struct CookieAgent {
    cookies: HashMap<String, String>,
}

impl CookieAgent {
    fn ingest(&mut self, headers: &axum::http::HeaderMap) {
        for val in headers.get_all(SET_COOKIE) {
            let s = val.to_str().expect("UTF-8 Set-Cookie");
            if let Some(pair) = s.split(';').next()
                && let Some((name, value)) = pair.split_once('=')
            {
                if value.is_empty() {
                    self.cookies.remove(name.trim());
                } else {
                    self.cookies
                        .insert(name.trim().to_owned(), value.trim().to_owned());
                }
            }
        }
    }

    fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn csrf(&self) -> Option<&str> {
        self.cookies
            .get(securevault_backend::services::csrf::CSRF_COOKIE_NAME)
            .map(String::as_str)
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    origin: Option<&str>,
    agent: &mut CookieAgent,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(orig) = origin {
        builder = builder.header(ORIGIN, orig);
    }
    if let Some(cookie) = agent.cookie_header() {
        builder = builder.header(COOKIE, cookie);
    }
    if let Some(csrf) = agent.csrf() {
        builder = builder.header(CSRF_HEADER_NAME, csrf);
    }

    let req = if let Some(payload) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(payload.to_string()))
            .expect("request builds")
    } else {
        builder.body(Body::empty()).expect("request builds")
    };

    let response = app.clone().oneshot(req).await.expect("service responds");
    let status = response.status();
    agent.ingest(response.headers());
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body reads")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    (status, json)
}

async fn create_regular_user_session(
    ctx: &mut AdminTestCtx,
    prefix: &str,
) -> (Uuid, String, CookieAgent) {
    let email = format!("{prefix}_{}@example.com", Uuid::new_v4());
    let mut agent = CookieAgent::default();

    let (csrf_status, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/csrf",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(csrf_status, StatusCode::OK);

    let (reg_status, reg_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(reg_status, StatusCode::CREATED);
    let user_id = Uuid::parse_str(reg_json["data"]["id"].as_str().expect("id")).expect("UUID");
    ctx.track(user_id);

    let (login_status, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK);

    (user_id, email, agent)
}

async fn create_admin_session(ctx: &mut AdminTestCtx) -> (Uuid, CookieAgent) {
    let email = format!("admin_int_{}@example.com", Uuid::new_v4());
    let pwd_svc = PasswordService::try_new().expect("password service");
    let seeded = seed_admin_account(
        &ctx.pool,
        &pwd_svc,
        &AdminSeedSettings {
            email: email.clone(),
            password: TEST_PASSWORD.to_owned(),
        },
    )
    .await
    .expect("admin seed succeeds");
    ctx.track(seeded.id);

    let mut agent = CookieAgent::default();
    let (csrf_status, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/csrf",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(csrf_status, StatusCode::OK);

    let (login_status, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK);

    (seeded.id, agent)
}

#[tokio::test]
async fn admin_endpoints_enforce_role_isolation_dashboard_users_events_and_deactivation() {
    let mut ctx = AdminTestCtx::setup().await;
    let (admin_id, mut admin_agent) = create_admin_session(&mut ctx).await;
    let (alice_id, alice_email, mut alice_agent) =
        create_regular_user_session(&mut ctx, "alice_admin").await;

    // 1. Unauthenticated access fails closed with 401
    let mut unauth_agent = CookieAgent::default();
    for path in [
        "/api/v1/admin/dashboard",
        "/api/v1/admin/users",
        "/api/v1/admin/security-events",
    ] {
        let (st, _) = send(&ctx.app, Method::GET, path, None, &mut unauth_agent, None).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{path} must reject unauthenticated callers"
        );
    }

    // 2. Regular User rejected with 403 FORBIDDEN on all /admin/* endpoints
    for path in [
        "/api/v1/admin/dashboard",
        "/api/v1/admin/users",
        "/api/v1/admin/security-events",
    ] {
        let (st, json) = send(&ctx.app, Method::GET, path, None, &mut alice_agent, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(json["error"]["code"], "FORBIDDEN");
    }

    // 3. Admin strictly blocked from /api/v1/vault* (ADR-0002)
    let (admin_vault_st, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(admin_vault_st, StatusCode::FORBIDDEN);

    // 4. Alice initializes a vault and logs a client_reported event (must never appear in admin security events!)
    let (init_st, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        Some(DEV_ORIGIN),
        &mut alice_agent,
        Some(json!({
            "kdf_algorithm": "argon2id",
            "kdf_params": { "memory_kib": 65536, "iterations": 3, "parallelism": 1 },
            "kdf_salt": STANDARD.encode([1_u8; 16]),
            "encryption_algorithm": "AES-256-GCM",
            "encrypted_sentinel": STANDARD.encode([2_u8; 32]),
            "verification_nonce": STANDARD.encode([3_u8; 12]),
        })),
    )
    .await;
    assert_eq!(init_st, StatusCode::CREATED);

    let (client_ev_st, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/activity/events",
        Some(DEV_ORIGIN),
        &mut alice_agent,
        Some(json!({ "event_type": "vault_unlocked" })),
    )
    .await;
    assert_eq!(client_ev_st, StatusCode::CREATED);

    // 5. Admin reads dashboard aggregates safely
    let (dash_st, dash_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/dashboard",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(dash_st, StatusCode::OK);
    assert!(dash_json["data"]["total_users"].as_i64().unwrap() >= 2);
    assert!(dash_json["data"]["active_users"].as_i64().unwrap() >= 2);
    assert!(dash_json["data"]["initialized_vaults"].as_i64().unwrap() >= 1);

    // 6. Admin searches for Alice safely, confirming zero password_hash exposure + SQLi parameterization
    let (users_st, users_json) = send(
        &ctx.app,
        Method::GET,
        &format!("/api/v1/admin/users?search={}&status=active", alice_email),
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(users_st, StatusCode::OK);
    let user_rows = users_json["data"]["users"].as_array().expect("users array");
    assert_eq!(user_rows.len(), 1);
    assert_eq!(user_rows[0]["id"], alice_id.to_string());
    assert_eq!(user_rows[0]["has_vault"], true);
    assert!(user_rows[0].get("password_hash").is_none());

    let (sqli_search_st, sqli_search_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/users?search=%27%20OR%20%271%27%3D%271",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(sqli_search_st, StatusCode::OK);
    assert_eq!(sqli_search_json["data"]["total"], 0);

    // 7. Admin deactivates Alice -> atomically revokes Alice's live session!
    let (self_st, _) = send(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{admin_id}/status"),
        Some(DEV_ORIGIN),
        &mut admin_agent,
        Some(json!({ "status": "inactive" })),
    )
    .await;
    assert_eq!(self_st, StatusCode::FORBIDDEN);

    let (deact_st, deact_json) = send(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{alice_id}/status"),
        Some(DEV_ORIGIN),
        &mut admin_agent,
        Some(json!({ "status": "inactive" })),
    )
    .await;
    assert_eq!(deact_st, StatusCode::OK);
    assert_eq!(deact_json["data"]["status"], "inactive");
    assert!(deact_json["data"]["revoked_sessions"].as_u64().unwrap() >= 1);

    let (alice_me_after, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut alice_agent,
        None,
    )
    .await;
    assert_eq!(alice_me_after, StatusCode::UNAUTHORIZED);

    // 8. Admin security events contains server_verified events (e.g. admin_user_status_changed)
    // and NEVER exposes client_reported vault_unlocked events (ADR-0003)
    let (sec_st, sec_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/security-events?limit=50",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(sec_st, StatusCode::OK);
    let sec_events = sec_json["data"]["events"].as_array().expect("events array");
    assert!(
        sec_events
            .iter()
            .any(|ev| ev["event_type"] == "admin_user_status_changed")
    );
    assert!(
        !sec_events
            .iter()
            .any(|ev| ev["event_type"] == "vault_unlocked")
    );

    let (bad_filter_st, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/security-events?event_type=invalid%27OR1%3D1",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    assert_eq!(bad_filter_st, StatusCode::BAD_REQUEST);

    ctx.cleanup().await;
}
