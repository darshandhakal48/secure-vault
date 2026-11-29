use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

use securevault_backend::app::build_router;
use securevault_backend::config::{AdminSeedSettings, AppEnv, Settings};
use securevault_backend::database::pool::{connect_pool, run_migrations};
use securevault_backend::errors::AppError;
use securevault_backend::middleware::auth::RequireRegularUser;
use securevault_backend::repositories::audit_logs::event_type;
use securevault_backend::services::auth::seed_admin_account;
use securevault_backend::services::csrf::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME};
use securevault_backend::services::jwt::SESSION_COOKIE_NAME;
use securevault_backend::services::password::PasswordService;
use securevault_backend::state::AppState;

const DEV_ORIGIN: &str = "http://localhost:5173";
const TEST_PASSWORD: &str = "CorrectHorseBatteryStaple1!";
const NEW_TEST_PASSWORD: &str = "UpdatedStrongAccountPass2!";

struct TestContext {
    pool: PgPool,
    state: AppState,
    app: Router,
    created_users: Vec<Uuid>,
}

impl TestContext {
    async fn setup(cookie_secure: bool) -> Self {
        let mut settings = Settings::from_env().expect(".env settings load for integration tests");
        settings.cookie_secure = cookie_secure;
        if cookie_secure {
            settings.app_env = AppEnv::Production;
        }

        let pool = connect_pool(&settings.database_url)
            .await
            .expect("live PostgreSQL connects");
        run_migrations(&pool)
            .await
            .expect("migrations apply cleanly");

        let state = AppState::try_new(settings, pool.clone()).expect("AppState constructs");
        let app = build_router(state.clone()).expect("router builds");

        Self {
            pool,
            state,
            app,
            created_users: Vec::new(),
        }
    }

    fn track_user(&mut self, user_id: Uuid) {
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
    fn ingest_set_cookie(&mut self, headers: &axum::http::HeaderMap) -> Vec<String> {
        let mut raw_headers = Vec::new();
        for val in headers.get_all(SET_COOKIE) {
            let s = val.to_str().expect("Set-Cookie header UTF-8").to_owned();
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
            raw_headers.push(s);
        }
        raw_headers
    }

    fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        let joined = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(joined)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    origin: Option<&str>,
    agent: &mut CookieAgent,
    csrf_override: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, Vec<String>) {
    let mut builder = Request::builder().method(method).uri(uri);

    if let Some(orig) = origin {
        builder = builder.header(ORIGIN, orig);
    }

    if let Some(cookie_str) = agent.cookie_header() {
        builder = builder.header(COOKIE, cookie_str);
    }

    if let Some(csrf) = csrf_override {
        builder = builder.header(CSRF_HEADER_NAME, csrf);
    } else if let Some(csrf_cookie) = agent.get(CSRF_COOKIE_NAME) {
        builder = builder.header(CSRF_HEADER_NAME, csrf_cookie);
    }

    let mut req = if let Some(payload) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        builder
            .body(Body::from(payload.to_string()))
            .expect("request builds")
    } else {
        builder.body(Body::empty()).expect("request builds")
    };
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40_000))));

    let response = app.clone().oneshot(req).await.expect("router responds");
    let status = response.status();
    let set_cookies = agent.ingest_set_cookie(response.headers());
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("response is valid JSON envelope");
    (status, json, set_cookies)
}

async fn fetch_csrf(app: &Router, agent: &mut CookieAgent) -> (String, Vec<String>) {
    let (status, json, set_cookies) = send_json(
        app,
        Method::GET,
        "/api/v1/auth/csrf",
        None,
        agent,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["success"], true);
    let token = json["data"]["csrfToken"]
        .as_str()
        .expect("csrfToken returned")
        .to_owned();
    assert_eq!(agent.get(CSRF_COOKIE_NAME), Some(token.as_str()));
    (token, set_cookies)
}

async fn register_and_login_user(
    ctx: &mut TestContext,
    email: &str,
    password: &str,
) -> (Uuid, CookieAgent, Vec<String>) {
    let mut agent = CookieAgent::default();
    let (_, _) = fetch_csrf(&ctx.app, &mut agent).await;

    let (status, reg_json, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let user_id = Uuid::parse_str(reg_json["data"]["id"].as_str().expect("id string"))
        .expect("valid user UUID");
    ctx.track_user(user_id);

    let (login_status, login_json, set_cookies) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK);
    assert_eq!(login_json["data"]["user"]["id"], user_id.to_string());

    (user_id, agent, set_cookies)
}

#[tokio::test]
async fn csrf_and_origin_guard_enforce_sec08_and_sec09() {
    let mut ctx = TestContext::setup(false).await;
    let email = format!("csrf_{}@example.com", Uuid::new_v4());
    let mut agent = CookieAgent::default();

    let (anon_csrf, csrf_cookies) = fetch_csrf(&ctx.app, &mut agent).await;
    assert_eq!(csrf_cookies.len(), 1);
    let raw_csrf = &csrf_cookies[0];
    assert!(raw_csrf.contains("SameSite=Lax"), "raw={raw_csrf}");
    assert!(raw_csrf.contains("Path=/"), "raw={raw_csrf}");
    assert!(
        !raw_csrf.contains("HttpOnly"),
        "sv_csrf must be readable by SPA"
    );

    // 1. Missing Origin -> 403 ORIGIN_FORBIDDEN (SEC-09)
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        None,
        &mut agent,
        None,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ORIGIN_FORBIDDEN");

    // 2. Evil Origin -> 403 ORIGIN_FORBIDDEN (SEC-09)
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some("https://evil.example"),
        &mut agent,
        None,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ORIGIN_FORBIDDEN");

    // 3. Missing X-CSRF-Token header -> 403 CSRF_INVALID (SEC-08)
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(""),
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "CSRF_INVALID");

    // 4. Mismatched X-CSRF-Token header -> 403 CSRF_INVALID (SEC-08)
    let mut forged_csrf = anon_csrf.clone();
    let tail = forged_csrf.pop().expect("non-empty");
    forged_csrf.push(if tail == 'a' { 'b' } else { 'a' });
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(&forged_csrf),
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "CSRF_INVALID");

    // 5. After login, pre-login "anon" CSRF cookie+header must NOT pass on authenticated session (bound to jti!)
    let (user_id, mut logged_in_agent, _) =
        register_and_login_user(&mut ctx, &email, TEST_PASSWORD).await;
    let rotated_csrf = logged_in_agent
        .get(CSRF_COOKIE_NAME)
        .expect("login rotates sv_csrf")
        .to_owned();
    assert_ne!(rotated_csrf, anon_csrf);

    logged_in_agent
        .cookies
        .insert(CSRF_COOKIE_NAME.to_owned(), anon_csrf.clone());
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(DEV_ORIGIN),
        &mut logged_in_agent,
        Some(&anon_csrf),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "CSRF_INVALID");

    // Restoring the jti-bound CSRF token succeeds on logout
    logged_in_agent
        .cookies
        .insert(CSRF_COOKIE_NAME.to_owned(), rotated_csrf);
    let (status, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(DEV_ORIGIN),
        &mut logged_in_agent,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let _ = user_id;
    ctx.cleanup().await;
}

#[tokio::test]
async fn registration_validates_inputs_normalizes_email_assigns_user_role_and_omits_session_cookie()
{
    let mut ctx = TestContext::setup(false).await;
    let unique = Uuid::new_v4();
    let raw_email = format!("  Alice.{unique}@Example.COM ");
    let normalized_email = format!("alice.{unique}@example.com");
    let mut agent = CookieAgent::default();
    let (_, _) = fetch_csrf(&ctx.app, &mut agent).await;

    // Weak password rejected as JSON VALIDATION_ERROR
    let (status, body, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({ "email": raw_email, "password": "short" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "VALIDATION_ERROR");

    // Malformed JSON rejected cleanly with VALIDATION_ERROR JSON envelope
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/register")
        .header(ORIGIN, DEV_ORIGIN)
        .header(COOKIE, agent.cookie_header().expect("csrf cookie"))
        .header(CSRF_HEADER_NAME, agent.get(CSRF_COOKIE_NAME).expect("csrf"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{malformed"))
        .expect("request builds");
    let bad_resp = ctx.app.clone().oneshot(bad_req).await.expect("responds");
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    let bad_json: Value = serde_json::from_slice(
        &bad_resp
            .into_body()
            .collect()
            .await
            .expect("collects")
            .to_bytes(),
    )
    .expect("valid JSON error");
    assert_eq!(bad_json["error"]["code"], "VALIDATION_ERROR");

    // Valid registration creates user with role=user and NO sv_session cookie
    let (status, reg_json, set_cookies) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({ "email": raw_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(reg_json["success"], true);
    assert_eq!(reg_json["data"]["email"], normalized_email);
    assert_eq!(reg_json["data"]["role"], "user");
    assert!(
        set_cookies
            .iter()
            .all(|h| !h.starts_with(&format!("{SESSION_COOKIE_NAME}="))),
        "registration must not auto-login or emit sv_session"
    );
    let user_id =
        Uuid::parse_str(reg_json["data"]["id"].as_str().expect("id")).expect("valid UUID");
    ctx.track_user(user_id);

    // Stored hash must be Argon2id PHC string (never plaintext)
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("user exists");
    assert!(stored_hash.starts_with("$argon2id$"));
    assert_ne!(stored_hash, TEST_PASSWORD);

    // Duplicate registration with mixed case -> 409 CONFLICT
    let (status, dup_json, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({ "email": normalized_email.to_uppercase(), "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(dup_json["error"]["code"], "CONFLICT");

    ctx.cleanup().await;
}

#[tokio::test]
async fn login_sets_cookie_attributes_handles_failures_non_disclosing_and_tracks_has_vault() {
    // Verify Secure attribute when COOKIE_SECURE=true
    let mut secure_ctx = TestContext::setup(true).await;
    let secure_email = format!("secure_{}@example.com", Uuid::new_v4());
    let (_, _, secure_cookies) =
        register_and_login_user(&mut secure_ctx, &secure_email, TEST_PASSWORD).await;
    let secure_session_header = secure_cookies
        .iter()
        .find(|h| h.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("sv_session header emitted");
    assert!(secure_session_header.contains("HttpOnly"));
    assert!(secure_session_header.contains("SameSite=Lax"));
    assert!(secure_session_header.contains("Path=/api/v1"));
    assert!(secure_session_header.contains("Max-Age=3600"));
    assert!(secure_session_header.contains("Secure"));
    secure_ctx.cleanup().await;

    // Development mode (`COOKIE_SECURE=false`) + failure modes + audit metadata
    let mut ctx = TestContext::setup(false).await;
    let email = format!("login_{}@example.com", Uuid::new_v4());
    let (user_id, mut agent, dev_cookies) =
        register_and_login_user(&mut ctx, &email, TEST_PASSWORD).await;
    let dev_session_header = dev_cookies
        .iter()
        .find(|h| h.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("sv_session header emitted");
    assert!(dev_session_header.contains("HttpOnly"));
    assert!(dev_session_header.contains("SameSite=Lax"));
    assert!(dev_session_header.contains("Path=/api/v1"));
    assert!(!dev_session_header.contains("; Secure"));

    // Simulate an initialized vault to confirm has_vault reflects DB state accurately
    sqlx::query(
        "INSERT INTO vaults (
            id, user_id, kdf_algorithm, kdf_params, kdf_salt,
            encryption_algorithm, encrypted_sentinel, verification_nonce, key_version
        ) VALUES ($1, $2, 'argon2id', $3, $4, 'AES-256-GCM', $5, $6, 1)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(json!({ "memory_kib": 65536, "iterations": 3, "parallelism": 1 }))
    .bind(vec![0x11_u8; 16])
    .bind(vec![0x22_u8; 48])
    .bind(vec![0x33_u8; 12])
    .execute(&ctx.pool)
    .await
    .expect("vault row inserts");

    let (me_status, me_json, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut agent,
        None,
        None,
    )
    .await;
    assert_eq!(me_status, StatusCode::OK);
    assert_eq!(me_json["data"]["has_vault"], true);
    assert!(
        me_json["data"]["created_at"]
            .as_str()
            .is_some_and(|s| s.contains('T') && s.ends_with('Z')),
        "created_at must serialize cleanly as RFC3339: {me_json}"
    );

    // Wrong password vs unknown email must return identical non-disclosing 401
    let mut probe_agent = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut probe_agent).await;

    let (wrong_pwd_status, wrong_pwd_json, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut probe_agent,
        None,
        Some(json!({ "email": email, "password": "WrongPassword123!" })),
    )
    .await;
    assert_eq!(wrong_pwd_status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_pwd_json["error"]["code"], "UNAUTHORIZED");

    let test_started_at = OffsetDateTime::now_utc();
    let unknown_email = format!("nobody_{}@example.com", Uuid::new_v4());
    let (unknown_status, unknown_json, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut probe_agent,
        None,
        Some(json!({ "email": unknown_email, "password": "SecretMistypedIntoEmail1!" })),
    )
    .await;
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_json, wrong_pwd_json);

    // Unknown-email failed login audit log must NEVER record raw submitted email
    let bad_audit_rows: Vec<(Value,)> = sqlx::query_as(
        "SELECT metadata FROM audit_logs
         WHERE user_id IS NULL AND event_type = $1 AND created_at >= $2
         ORDER BY created_at DESC LIMIT 5",
    )
    .bind(event_type::LOGIN_FAILED)
    .bind(test_started_at)
    .fetch_all(&ctx.pool)
    .await
    .expect("audit rows load");
    assert!(!bad_audit_rows.is_empty());
    for (meta,) in &bad_audit_rows {
        assert!(!meta.to_string().contains(&unknown_email));
    }

    let _ = sqlx::query(
        "DELETE FROM audit_logs WHERE user_id IS NULL AND event_type = $1 AND created_at >= $2",
    )
    .bind(event_type::LOGIN_FAILED)
    .bind(test_started_at)
    .execute(&ctx.pool)
    .await;

    ctx.cleanup().await;
}

#[tokio::test]
async fn session_listing_individual_revocation_logout_expiry_and_password_change_revoke_correctly()
{
    let mut ctx = TestContext::setup(false).await;
    let alice_email = format!("alice_{}@example.com", Uuid::new_v4());
    let bob_email = format!("bob_{}@example.com", Uuid::new_v4());

    // Alice opens Session 1 and Session 2; Bob opens his own session
    let (alice_id, mut s1, _) =
        register_and_login_user(&mut ctx, &alice_email, TEST_PASSWORD).await;
    let mut s2 = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut s2).await;
    let (s2_login_status, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut s2,
        None,
        Some(json!({ "email": alice_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(s2_login_status, StatusCode::OK);

    let (bob_id, mut bob_agent, _) =
        register_and_login_user(&mut ctx, &bob_email, TEST_PASSWORD).await;

    // Session list from S2 hides token_id and marks only S2 as is_current=true
    let (list_status, list_json, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/sessions",
        None,
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    let sessions = list_json["data"]["sessions"]
        .as_array()
        .expect("sessions array");
    assert_eq!(sessions.len(), 2);
    assert!(!list_json.to_string().contains("token_id"));
    let s1_id = sessions
        .iter()
        .find(|s| s["is_current"] == false)
        .and_then(|s| s["id"].as_str())
        .expect("S1 listed as non-current")
        .to_owned();
    let s2_id = sessions
        .iter()
        .find(|s| s["is_current"] == true)
        .and_then(|s| s["id"].as_str())
        .expect("S2 listed as current")
        .to_owned();

    // Cross-user session revocation must return non-disclosing 404 (SEC-02)
    let (bob_list_status, bob_list_json, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/sessions",
        None,
        &mut bob_agent,
        None,
        None,
    )
    .await;
    assert_eq!(bob_list_status, StatusCode::OK);
    let bob_session_id = bob_list_json["data"]["sessions"][0]["id"]
        .as_str()
        .expect("bob session id");

    let (cross_status, cross_json, _) = send_json(
        &ctx.app,
        Method::DELETE,
        &format!("/api/v1/auth/sessions/{bob_session_id}"),
        Some(DEV_ORIGIN),
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(cross_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_json["error"]["code"], "NOT_FOUND");

    // Bad UUID path parameter returns 400 VALIDATION_ERROR JSON envelope
    let (bad_path_status, bad_path_json, _) = send_json(
        &ctx.app,
        Method::DELETE,
        "/api/v1/auth/sessions/not-a-uuid",
        Some(DEV_ORIGIN),
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(bad_path_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_path_json["error"]["code"], "VALIDATION_ERROR");

    // Revoke S1 while authenticated as S2: S1 immediately returns 401; S2 remains active
    let (rev_s1_status, rev_s1_json, _) = send_json(
        &ctx.app,
        Method::DELETE,
        &format!("/api/v1/auth/sessions/{s1_id}"),
        Some(DEV_ORIGIN),
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(rev_s1_status, StatusCode::OK);
    assert_eq!(rev_s1_json["data"]["is_current"], false);

    let (s1_me_status, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s1,
        None,
        None,
    )
    .await;
    assert_eq!(s1_me_status, StatusCode::UNAUTHORIZED);

    // Revoke current session S2 clears sv_session and invalidates S2
    let (rev_s2_status, rev_s2_json, rev_s2_cookies) = send_json(
        &ctx.app,
        Method::DELETE,
        &format!("/api/v1/auth/sessions/{s2_id}"),
        Some(DEV_ORIGIN),
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(rev_s2_status, StatusCode::OK);
    assert_eq!(rev_s2_json["data"]["is_current"], true);
    assert!(
        rev_s2_cookies
            .iter()
            .any(|h| h.starts_with(&format!("{SESSION_COOKIE_NAME}=;")) && h.contains("Max-Age=0")),
        "revoking current session must clear sv_session: {rev_s2_cookies:?}"
    );
    let (s2_me_after, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s2,
        None,
        None,
    )
    .await;
    assert_eq!(s2_me_after, StatusCode::UNAUTHORIZED);

    // Login again across two fresh sessions (s3, s4), verify change-password revokes ALL sessions
    let mut s3 = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut s3).await;
    let (l3, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut s3,
        None,
        Some(json!({ "email": alice_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(l3, StatusCode::OK);

    let mut s4 = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut s4).await;
    let (l4, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut s4,
        None,
        Some(json!({ "email": alice_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(l4, StatusCode::OK);

    // Wrong current_password rejected with 401
    let (bad_cp_status, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/change-password",
        Some(DEV_ORIGIN),
        &mut s3,
        None,
        Some(json!({
            "current_password": "WrongCurrentPassword1!",
            "new_password": NEW_TEST_PASSWORD
        })),
    )
    .await;
    assert_eq!(bad_cp_status, StatusCode::UNAUTHORIZED);

    // Valid change-password clears s3 cookies and revokes BOTH s3 and s4
    let s3_jwt_before = s3.get(SESSION_COOKIE_NAME).expect("s3 cookie").to_owned();
    let (cp_status, _, cp_cookies) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/change-password",
        Some(DEV_ORIGIN),
        &mut s3,
        None,
        Some(json!({
            "current_password": TEST_PASSWORD,
            "new_password": NEW_TEST_PASSWORD
        })),
    )
    .await;
    assert_eq!(cp_status, StatusCode::OK);
    assert!(
        cp_cookies
            .iter()
            .any(|h| h.starts_with(&format!("{SESSION_COOKIE_NAME}=;")) && h.contains("Max-Age=0"))
    );

    // Even replaying old JWT from s3 or s4 fails with 401
    s3.cookies
        .insert(SESSION_COOKIE_NAME.to_owned(), s3_jwt_before);
    let (s3_me_after, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s3,
        None,
        None,
    )
    .await;
    assert_eq!(s3_me_after, StatusCode::UNAUTHORIZED);

    let (s4_me_after, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s4,
        None,
        None,
    )
    .await;
    assert_eq!(s4_me_after, StatusCode::UNAUTHORIZED);

    // DB-expired session and expired JWT are both rejected with 401
    let mut s5 = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut s5).await;
    let (l5, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut s5,
        None,
        Some(json!({ "email": alice_email, "password": NEW_TEST_PASSWORD })),
    )
    .await;
    assert_eq!(l5, StatusCode::OK);

    // Force DB expires_at in the past -> /auth/me fails 401
    sqlx::query(
        "UPDATE sessions SET expires_at = NOW() - INTERVAL '10 minutes' WHERE user_id = $1",
    )
    .bind(alice_id)
    .execute(&ctx.pool)
    .await
    .expect("expires session in DB");
    let (db_exp_status, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s5,
        None,
        None,
    )
    .await;
    assert_eq!(db_exp_status, StatusCode::UNAUTHORIZED);

    // Directly test expired JWT claim even with valid DB session row
    let past_token_id = Uuid::new_v4();
    let future_exp = OffsetDateTime::now_utc() + Duration::hours(1);
    sqlx::query("INSERT INTO sessions (id, user_id, token_id, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::new_v4())
        .bind(alice_id)
        .bind(past_token_id)
        .bind(future_exp)
        .execute(&ctx.pool)
        .await
        .expect("session row inserts");
    let (expired_jwt, _) = ctx
        .state
        .jwt()
        .issue_token(
            alice_id,
            past_token_id,
            OffsetDateTime::now_utc() - Duration::seconds(4000),
        )
        .expect("expired JWT builds");
    s5.cookies
        .insert(SESSION_COOKIE_NAME.to_owned(), expired_jwt);
    let (jwt_exp_status, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut s5,
        None,
        None,
    )
    .await;
    assert_eq!(jwt_exp_status, StatusCode::UNAUTHORIZED);

    let _ = bob_id;
    ctx.cleanup().await;
}

#[tokio::test]
async fn seed_admin_role_guards_status_revocation_and_client_ip_audit_work_end_to_end() {
    let mut ctx = TestContext::setup(false).await;
    let password_svc = PasswordService::try_new().expect("password service builds");

    // 1. Create a regular user first
    let user_email = format!("reg_{}@example.com", Uuid::new_v4());
    let (user_id, mut user_agent, _) =
        register_and_login_user(&mut ctx, &user_email, TEST_PASSWORD).await;

    // Seed admin rejects claiming an email already owned by a regular user
    let conflict_seed = AdminSeedSettings {
        email: user_email.clone(),
        password: "AdminStrongPassword123!".to_owned(),
    };
    let conflict = seed_admin_account(&ctx.pool, &password_svc, &conflict_seed).await;
    assert!(matches!(conflict, Err(AppError::Conflict(_))));

    // 2. Idempotently seed a fresh admin account and refresh it a second time
    let admin_email = format!("seedadmin_{}@example.com", Uuid::new_v4());
    let seed_v1 = AdminSeedSettings {
        email: admin_email.clone(),
        password: "AdminSeedPasswordOne1!".to_owned(),
    };
    let admin_1 = seed_admin_account(&ctx.pool, &password_svc, &seed_v1)
        .await
        .expect("first admin seed succeeds");
    ctx.track_user(admin_1.id);
    assert_eq!(admin_1.role, "admin");

    let seed_v2 = AdminSeedSettings {
        email: admin_email.clone(),
        password: "AdminSeedPasswordTwo2!".to_owned(),
    };
    let admin_2 = seed_admin_account(&ctx.pool, &password_svc, &seed_v2)
        .await
        .expect("second idempotent admin seed succeeds");
    assert_eq!(
        admin_1.id, admin_2.id,
        "idempotent upsert preserves admin ID"
    );

    // 3. Regular user cannot hit /admin/* -> 403 FORBIDDEN (SEC-03)
    let (user_forbidden_status, user_forbidden_json, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{user_id}/status"),
        Some(DEV_ORIGIN),
        &mut user_agent,
        None,
        Some(json!({ "status": "inactive" })),
    )
    .await;
    assert_eq!(user_forbidden_status, StatusCode::FORBIDDEN);
    assert_eq!(user_forbidden_json["error"]["code"], "FORBIDDEN");

    // 4. Login as admin -> has_vault always false
    let mut admin_agent = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut admin_agent).await;
    let (admin_login_status, admin_login_json, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut admin_agent,
        None,
        Some(json!({ "email": admin_email, "password": seed_v2.password })),
    )
    .await;
    assert_eq!(admin_login_status, StatusCode::OK);
    assert_eq!(admin_login_json["data"]["user"]["role"], "admin");
    assert_eq!(admin_login_json["data"]["user"]["has_vault"], false);

    // 5. Role guard symmetry: admin is rejected with 403 on RequireRegularUser routes
    let role_probe_router = ctx.app.clone().merge(
        Router::new()
            .route(
                "/api/v1/vault-role-probe",
                get(|RequireRegularUser(_): RequireRegularUser| async { StatusCode::OK }),
            )
            .with_state(ctx.state.clone()),
    );
    let (admin_vault_probe_status, probe_json, _) = send_json(
        &role_probe_router,
        Method::GET,
        "/api/v1/vault-role-probe",
        None,
        &mut admin_agent,
        None,
        None,
    )
    .await;
    assert_eq!(admin_vault_probe_status, StatusCode::FORBIDDEN);
    assert_eq!(probe_json["error"]["code"], "FORBIDDEN");

    // 6. Admin cannot deactivate self -> 403 FORBIDDEN
    let (self_status, self_json, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{}/status", admin_1.id),
        Some(DEV_ORIGIN),
        &mut admin_agent,
        None,
        Some(json!({ "status": "inactive" })),
    )
    .await;
    assert_eq!(self_status, StatusCode::FORBIDDEN);
    assert_eq!(self_json["error"]["code"], "FORBIDDEN");

    // 7. Admin deactivates regular user -> atomic session revocation + login rejection + ConnectInfo audit IP
    let peer_addr: SocketAddr = "198.51.100.7:41234".parse().expect("valid IP");
    let deactivate_req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/api/v1/admin/users/{user_id}/status"))
        .header(ORIGIN, DEV_ORIGIN)
        .header(COOKIE, admin_agent.cookie_header().expect("admin cookie"))
        .header(
            CSRF_HEADER_NAME,
            admin_agent.get(CSRF_COOKIE_NAME).expect("admin csrf"),
        )
        .header(CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(peer_addr))
        .body(Body::from(json!({ "status": "inactive" }).to_string()))
        .expect("request builds");
    let deact_resp = ctx
        .app
        .clone()
        .oneshot(deactivate_req)
        .await
        .expect("responds");
    assert_eq!(deact_resp.status(), StatusCode::OK);
    let deact_json: Value = serde_json::from_slice(
        &deact_resp
            .into_body()
            .collect()
            .await
            .expect("collects")
            .to_bytes(),
    )
    .expect("valid JSON");
    assert_eq!(deact_json["data"]["status"], "inactive");
    assert_eq!(deact_json["data"]["revoked_sessions"], 1);

    // User's active session immediately rejected with 401
    let (user_me_after, _, _) = send_json(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut user_agent,
        None,
        None,
    )
    .await;
    assert_eq!(user_me_after, StatusCode::UNAUTHORIZED);

    // Inactive user cannot login (returns non-disclosing 401)
    let mut fresh_agent = CookieAgent::default();
    let _ = fetch_csrf(&ctx.app, &mut fresh_agent).await;
    let (inactive_login, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut fresh_agent,
        None,
        Some(json!({ "email": user_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(inactive_login, StatusCode::UNAUTHORIZED);

    // Verify ConnectInfo peer IP was captured in audit_logs for admin_user_status_changed
    let recorded_ip: Option<ipnet::IpNet> = sqlx::query_scalar(
        "SELECT ip_address FROM audit_logs
         WHERE user_id = $1 AND event_type = $2
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(admin_1.id)
    .bind(event_type::ADMIN_USER_STATUS_CHANGED)
    .fetch_one(&ctx.pool)
    .await
    .expect("audit event exists");
    assert_eq!(
        recorded_ip.map(|net| net.addr()),
        Some(IpAddr::V4("198.51.100.7".parse().expect("ip")))
    );

    // Re-activating user succeeds and allows login again
    let (reactivate_status, reactivate_json, _) = send_json(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{user_id}/status"),
        Some(DEV_ORIGIN),
        &mut admin_agent,
        None,
        Some(json!({ "status": "active" })),
    )
    .await;
    assert_eq!(reactivate_status, StatusCode::OK);
    assert_eq!(reactivate_json["data"]["status"], "active");

    let (relogin_status, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut fresh_agent,
        None,
        Some(json!({ "email": user_email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(relogin_status, StatusCode::OK);

    ctx.cleanup().await;
}

static AUTH_CAPTURED_LOGS: OnceLock<Arc<Mutex<Option<Vec<u8>>>>> = OnceLock::new();
static AUTH_TRACING_INIT: OnceLock<()> = OnceLock::new();

#[derive(Clone, Copy)]
struct AuthLogMakeWriter;

struct AuthLogWriter {
    target: Arc<Mutex<Option<Vec<u8>>>>,
}

impl Write for AuthLogWriter {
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

impl<'a> MakeWriter<'a> for AuthLogMakeWriter {
    type Writer = AuthLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        let target = AUTH_CAPTURED_LOGS
            .get_or_init(|| Arc::new(Mutex::new(None)))
            .clone();
        AuthLogWriter { target }
    }
}

fn capture_auth_logs() -> Arc<Mutex<Option<Vec<u8>>>> {
    let buf = AUTH_CAPTURED_LOGS
        .get_or_init(|| Arc::new(Mutex::new(None)))
        .clone();
    AUTH_TRACING_INIT.get_or_init(|| {
        let subscriber = fmt()
            .with_writer(AuthLogMakeWriter)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
    buf
}

#[tokio::test]
async fn auth_flows_never_log_passwords_tokens_hashes_or_secrets() {
    let buffer = capture_auth_logs();
    {
        let mut guard = buffer.lock().expect("log lock");
        *guard = Some(Vec::new());
    }

    let mut ctx = TestContext::setup(false).await;
    let email = format!("logcheck_{}@example.com", Uuid::new_v4());
    let (user_id, mut agent, _) = register_and_login_user(&mut ctx, &email, TEST_PASSWORD).await;
    let session_cookie = agent
        .get(SESSION_COOKIE_NAME)
        .expect("sv_session")
        .to_owned();
    let csrf_cookie = agent.get(CSRF_COOKIE_NAME).expect("sv_csrf").to_owned();

    let (cp_status, _, _) = send_json(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/change-password",
        Some(DEV_ORIGIN),
        &mut agent,
        None,
        Some(json!({
            "current_password": TEST_PASSWORD,
            "new_password": NEW_TEST_PASSWORD
        })),
    )
    .await;
    assert_eq!(cp_status, StatusCode::OK);

    let logged = {
        let mut guard = buffer.lock().expect("log lock");
        let bytes = guard.take().unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    };

    assert!(!logged.contains(TEST_PASSWORD));
    assert!(!logged.contains(NEW_TEST_PASSWORD));
    assert!(!logged.contains(&session_cookie));
    assert!(!logged.contains(&csrf_cookie));
    assert!(!logged.contains("$argon2id$"));
    assert!(!logged.contains(&ctx.state.settings().jwt_secret));
    assert!(!logged.contains(&ctx.state.settings().csrf_hmac_secret));

    let _ = user_id;
    ctx.cleanup().await;
}
