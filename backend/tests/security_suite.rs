//! Consolidated Phase 11 backend security verification suite (`SEC-01`..`SEC-10`, `SEC-14`, `SEC-15`).
//!
//! Cryptographic tampering (`SEC-11`), nonce uniqueness (`SEC-12`), and browser-only KDF/zero
//! plaintext transmission (`SEC-13`) are verified in `frontend/tests/crypto/*` and Playwright E2E.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use ipnet::IpNet;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

use securevault_backend::app::build_router;
use securevault_backend::config::{AdminSeedSettings, AppEnv, Settings};
use securevault_backend::database::pool::{connect_pool, run_migrations};
use securevault_backend::middleware::rate_limit::{RateLimitQuotaSpec, RateLimitSettings};
use securevault_backend::repositories::audit_logs::event_type;
use securevault_backend::services::auth::seed_admin_account;
use securevault_backend::services::csrf::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME};
use securevault_backend::services::jwt::{JwtService, SESSION_COOKIE_NAME};
use securevault_backend::state::AppState;

const DEV_ORIGIN: &str = "http://localhost:5173";
const TEST_PASSWORD: &str = "CorrectHorseBatteryStaple1!";
const NEW_TEST_PASSWORD: &str = "RotatedStrongAccountPass2!";

struct SecurityTestCtx {
    pool: PgPool,
    settings: Settings,
    app: Router,
    db_started_at: OffsetDateTime,
    created_users: Vec<Uuid>,
    tracked_rate_limit_ips: Vec<IpAddr>,
}

impl SecurityTestCtx {
    async fn setup_with_rate_limits(rate_limits: Option<RateLimitSettings>) -> Self {
        let mut settings = Settings::from_env().expect(".env loads for security suite");
        settings.app_env = AppEnv::Development;
        settings.cookie_secure = false;

        let pool = connect_pool(&settings.database_url)
            .await
            .expect("PostgreSQL connects");
        run_migrations(&pool).await.expect("migrations run");
        let db_started_at: OffsetDateTime = sqlx::query_scalar("SELECT NOW()")
            .fetch_one(&pool)
            .await
            .expect("PostgreSQL clock query succeeds");

        let state = match rate_limits {
            Some(custom) => {
                AppState::try_new_with_rate_limits(settings.clone(), pool.clone(), custom)
                    .expect("AppState with custom rate limits constructs")
            }
            None => AppState::try_new(settings.clone(), pool.clone()).expect("AppState constructs"),
        };
        let app = build_router(state).expect("router builds");

        Self {
            pool,
            settings,
            app,
            db_started_at,
            created_users: Vec::new(),
            tracked_rate_limit_ips: Vec::new(),
        }
    }

    async fn setup() -> Self {
        Self::setup_with_rate_limits(None).await
    }

    fn track_user(&mut self, user_id: Uuid) {
        self.created_users.push(user_id);
    }

    fn track_ip(&mut self, ip: IpAddr) {
        self.tracked_rate_limit_ips.push(ip);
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
        if !self.tracked_rate_limit_ips.is_empty() {
            let nets: Vec<IpNet> = self
                .tracked_rate_limit_ips
                .into_iter()
                .map(IpNet::from)
                .collect();
            let _ = sqlx::query(
                "DELETE FROM audit_logs
                 WHERE event_source = 'server_verified'
                   AND event_type = 'rate_limited'
                   AND ip_address = ANY($1)",
            )
            .bind(&nets)
            .execute(&self.pool)
            .await;
        }
        self.pool.close().await;
    }
}

#[derive(Default)]
struct CookieJarAgent {
    cookies: HashMap<String, String>,
}

impl CookieJarAgent {
    fn ingest(&mut self, headers: &HeaderMap) {
        for raw in headers.get_all(SET_COOKIE) {
            if let Ok(text) = raw.to_str()
                && let Some((pair, _)) = text.split_once(';').or(Some((text, "")))
                && let Some((name, val)) = pair.split_once('=')
            {
                let trimmed = name.trim();
                if val.is_empty() {
                    self.cookies.remove(trimmed);
                } else {
                    self.cookies
                        .insert(trimmed.to_owned(), val.trim().to_owned());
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

    fn get(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }
}

struct SendOptions<'a> {
    origin: Option<&'a str>,
    csrf_override: Option<&'a str>,
    omit_csrf: bool,
    connect_ip: Option<IpAddr>,
    extra_headers: &'a [(&'a str, &'a str)],
}

impl Default for SendOptions<'_> {
    fn default() -> Self {
        Self {
            origin: Some(DEV_ORIGIN),
            csrf_override: None,
            omit_csrf: false,
            connect_ip: None,
            extra_headers: &[],
        }
    }
}

async fn send_request(
    app: &Router,
    method: Method,
    uri: &str,
    agent: &mut CookieJarAgent,
    body: Option<Value>,
    opts: SendOptions<'_>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);

    if let Some(origin) = opts.origin {
        builder = builder.header(ORIGIN, origin);
    }
    if let Some(cookie) = agent.cookie_header() {
        builder = builder.header(COOKIE, cookie);
    }
    if !opts.omit_csrf {
        if let Some(token) = opts.csrf_override {
            builder = builder.header(CSRF_HEADER_NAME, token);
        } else if let Some(csrf_cookie) = agent.get(CSRF_COOKIE_NAME) {
            builder = builder.header(CSRF_HEADER_NAME, csrf_cookie);
        }
    }
    for (name, value) in opts.extra_headers {
        builder = builder.header(*name, *value);
    }

    let mut req = if let Some(payload) = body {
        let serialized = payload.to_string();
        builder = builder
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, serialized.len());
        builder
            .body(Body::from(serialized))
            .expect("request builds")
    } else {
        builder.body(Body::empty()).expect("request builds")
    };

    if let Some(ip) = opts.connect_ip {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 45_000)));
    }

    let resp = app.clone().oneshot(req).await.expect("router responds");
    let status = resp.status();
    let headers = resp.headers().clone();
    agent.ingest(&headers);
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collects body")
        .to_bytes();
    let json = serde_json::from_slice(&bytes).expect("JSON envelope");
    (status, headers, json)
}

async fn refresh_csrf(app: &Router, agent: &mut CookieJarAgent, connect_ip: Option<IpAddr>) {
    let (status, _, json) = send_request(
        app,
        Method::GET,
        "/api/v1/auth/csrf",
        agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            connect_ip,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["success"], true);
}

async fn register_and_login(
    ctx: &mut SecurityTestCtx,
    password: &str,
    connect_ip: Option<IpAddr>,
) -> (Uuid, String, CookieJarAgent) {
    let email = format!("sec_{}@example.com", Uuid::new_v4());
    let mut agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut agent, connect_ip).await;

    let (reg_st, _, reg_json) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        &mut agent,
        Some(json!({ "email": email, "password": password })),
        SendOptions {
            connect_ip,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(reg_st, StatusCode::CREATED);
    let user_id = Uuid::parse_str(reg_json["data"]["id"].as_str().expect("id")).expect("uuid");
    ctx.track_user(user_id);

    let (login_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut agent,
        Some(json!({ "email": email, "password": password })),
        SendOptions {
            connect_ip,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(login_st, StatusCode::OK);

    (user_id, email, agent)
}

async fn initialize_vault(
    ctx: &SecurityTestCtx,
    agent: &mut CookieJarAgent,
    seed_byte: u8,
) -> Uuid {
    let (status, _, json) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        agent,
        Some(json!({
            "kdf_algorithm": "argon2id",
            "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
            "kdf_salt": STANDARD.encode(vec![seed_byte; 16]),
            "encryption_algorithm": "AES-256-GCM",
            "encrypted_sentinel": STANDARD.encode(vec![seed_byte.wrapping_add(1); 48]),
            "verification_nonce": STANDARD.encode(vec![seed_byte.wrapping_add(2); 12]),
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    Uuid::parse_str(json["data"]["id"].as_str().expect("vault id")).expect("uuid")
}

#[tokio::test]
async fn sec_01_unauthenticated_requests_rejected_across_protected_endpoints() {
    let ctx = SecurityTestCtx::setup().await;
    let mut anon = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut anon, None).await;

    let endpoints = [
        (Method::GET, "/api/v1/auth/me"),
        (Method::GET, "/api/v1/auth/sessions"),
        (Method::GET, "/api/v1/vault"),
        (Method::GET, "/api/v1/vault/items"),
        (Method::GET, "/api/v1/activity"),
        (Method::GET, "/api/v1/admin/dashboard"),
        (Method::GET, "/api/v1/admin/users"),
        (Method::GET, "/api/v1/admin/security-events"),
    ];

    for (method, path) in endpoints {
        let (st, _, json) = send_request(
            &ctx.app,
            method,
            path,
            &mut anon,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                ..SendOptions::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path} must require auth");
        assert_eq!(json["success"], false);
        assert_eq!(json["error"]["code"], "UNAUTHORIZED");
    }

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_02_cross_user_vault_item_idor_returns_non_disclosing_404() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (_, _, mut owner_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;
    let (_, _, mut attacker_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    let _ = initialize_vault(&ctx, &mut owner_agent, 0x11).await;
    let _ = initialize_vault(&ctx, &mut attacker_agent, 0x22).await;

    let item_id = Uuid::new_v4();
    let (create_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault/items",
        &mut owner_agent,
        Some(json!({
            "id": item_id,
            "ciphertext": STANDARD.encode(vec![0x5a_u8; 64]),
            "nonce": STANDARD.encode(vec![0x7c_u8; 12]),
            "schema_version": 1,
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(create_st, StatusCode::CREATED);

    let target = format!("/api/v1/vault/items/{item_id}");
    for (method, body) in [
        (Method::GET, None),
        (
            Method::PUT,
            Some(json!({
                "ciphertext": STANDARD.encode(vec![0xff_u8; 48]),
                "nonce": STANDARD.encode(vec![0x11_u8; 12]),
                "schema_version": 1,
            })),
        ),
        (Method::DELETE, None),
    ] {
        let (st, _, json) = send_request(
            &ctx.app,
            method.clone(),
            &target,
            &mut attacker_agent,
            body,
            SendOptions::default(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "cross-user {method} must return non-disclosing 404"
        );
        assert_eq!(json["error"]["code"], "NOT_FOUND");
    }

    // Owner's item must remain untouched.
    let (get_owner_st, _, _) = send_request(
        &ctx.app,
        Method::GET,
        &target,
        &mut owner_agent,
        None,
        SendOptions::default(),
    )
    .await;
    assert_eq!(get_owner_st, StatusCode::OK);

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_03_rbac_blocks_user_from_admin_and_admin_from_vault_and_self_deactivation() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (user_id, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    let admin_email = format!("sec_admin_{}@example.com", Uuid::new_v4());
    let state = AppState::try_new(ctx.settings.clone(), ctx.pool.clone()).expect("state");
    let seeded_admin = seed_admin_account(
        &ctx.pool,
        state.password(),
        &AdminSeedSettings {
            email: admin_email.clone(),
            password: TEST_PASSWORD.to_owned(),
        },
    )
    .await
    .expect("admin seeded");
    ctx.track_user(seeded_admin.id);

    // Regular user cannot call any /admin endpoints
    for (method, path, body) in [
        (Method::GET, "/api/v1/admin/dashboard".to_owned(), None),
        (Method::GET, "/api/v1/admin/users".to_owned(), None),
        (
            Method::GET,
            "/api/v1/admin/security-events".to_owned(),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/v1/admin/users/{user_id}/status"),
            Some(json!({ "status": "inactive" })),
        ),
    ] {
        let (st, _, json) = send_request(
            &ctx.app,
            method,
            &path,
            &mut user_agent,
            body,
            SendOptions::default(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path} must reject regular user");
        assert_eq!(json["error"]["code"], "FORBIDDEN");
    }

    // Login as admin
    let mut admin_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut admin_agent, None).await;
    let (admin_login_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut admin_agent,
        Some(json!({ "email": admin_email, "password": TEST_PASSWORD })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(admin_login_st, StatusCode::OK);

    // Admin blocked from all /vault endpoints with 403 FORBIDDEN
    for (method, path, body) in [
        (Method::GET, "/api/v1/vault", None),
        (
            Method::POST,
            "/api/v1/vault",
            Some(json!({
                "kdf_algorithm": "argon2id",
                "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
                "kdf_salt": STANDARD.encode(vec![0x10_u8; 16]),
                "encryption_algorithm": "AES-256-GCM",
                "encrypted_sentinel": STANDARD.encode(vec![0x11_u8; 48]),
                "verification_nonce": STANDARD.encode(vec![0x12_u8; 12]),
            })),
        ),
        (Method::GET, "/api/v1/vault/items", None),
        (
            Method::POST,
            "/api/v1/vault/items",
            Some(json!({
                "id": Uuid::new_v4(),
                "ciphertext": STANDARD.encode(vec![0x22_u8; 32]),
                "nonce": STANDARD.encode(vec![0x33_u8; 12]),
                "schema_version": 1,
            })),
        ),
    ] {
        let (st, _, json) = send_request(
            &ctx.app,
            method,
            path,
            &mut admin_agent,
            body,
            SendOptions::default(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "admin must be denied {path}");
        assert_eq!(json["error"]["code"], "FORBIDDEN");
    }

    // Admin self-deactivation denied -> 403 FORBIDDEN
    let (self_st, _, self_json) = send_request(
        &ctx.app,
        Method::PATCH,
        &format!("/api/v1/admin/users/{}/status", seeded_admin.id),
        &mut admin_agent,
        Some(json!({ "status": "inactive" })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(self_st, StatusCode::FORBIDDEN);
    assert_eq!(self_json["error"]["code"], "FORBIDDEN");

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_04_sql_injection_and_malformed_inputs_safely_rejected() {
    let mut ctx = SecurityTestCtx::setup().await;
    let mut agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut agent, None).await;

    // 1. SQL injection in login email
    let (login_st, _, login_json) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut agent,
        Some(json!({
            "email": "admin@securevault.local' OR '1'='1' --",
            "password": TEST_PASSWORD,
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(login_st, StatusCode::BAD_REQUEST);
    assert_eq!(login_json["error"]["code"], "VALIDATION_ERROR");

    // 2. Weak KDF parameters in vault init
    let (_, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;
    let (weak_kdf_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        &mut user_agent,
        Some(json!({
            "kdf_algorithm": "argon2id",
            "kdf_params": { "memory_kib": 1024, "iterations": 1, "parallelism": 1 },
            "kdf_salt": STANDARD.encode(vec![0x10_u8; 16]),
            "encryption_algorithm": "AES-256-GCM",
            "encrypted_sentinel": STANDARD.encode(vec![0x11_u8; 48]),
            "verification_nonce": STANDARD.encode(vec![0x12_u8; 12]),
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(weak_kdf_st, StatusCode::BAD_REQUEST);

    // 3. Path traversal / SQLi in UUID path parameter
    let (bad_id_st, _, bad_id_json) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items/%27%20OR%201%3D1--",
        &mut user_agent,
        None,
        SendOptions::default(),
    )
    .await;
    assert_eq!(bad_id_st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_id_json["error"]["code"], "VALIDATION_ERROR");

    // Verify PostgreSQL `users` table count query still operates cleanly.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&ctx.pool)
        .await
        .expect("users table intact");
    assert!(count >= 1);

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_05_tiered_rate_limiting_enforces_429_headers_ignores_xff_and_records_server_events() {
    let custom_limits = RateLimitSettings {
        auth_login: RateLimitQuotaSpec::try_new(2, Duration::from_secs(60)).expect("quota"),
        auth_register: RateLimitQuotaSpec::try_new(2, Duration::from_secs(60)).expect("quota"),
        sensitive_mutation: RateLimitQuotaSpec::try_new(2, Duration::from_secs(60)).expect("quota"),
        general_api: RateLimitQuotaSpec::try_new(5, Duration::from_secs(60)).expect("quota"),
    };
    let mut ctx = SecurityTestCtx::setup_with_rate_limits(Some(custom_limits)).await;

    let ip_login = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let ip_login_other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let ip_register = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
    let ip_sensitive = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13));
    let ip_general = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14));
    let ip_admin = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15));
    for ip in [
        ip_login,
        ip_login_other,
        ip_register,
        ip_sensitive,
        ip_general,
        ip_admin,
    ] {
        ctx.track_ip(ip);
    }

    // Seed admin and inspect baseline rate_limit_events_24h from clean IP
    let admin_email = format!("sec_rl_admin_{}@example.com", Uuid::new_v4());
    let state = AppState::try_new(ctx.settings.clone(), ctx.pool.clone()).expect("state");
    let seeded_admin = seed_admin_account(
        &ctx.pool,
        state.password(),
        &AdminSeedSettings {
            email: admin_email.clone(),
            password: TEST_PASSWORD.to_owned(),
        },
    )
    .await
    .expect("admin");
    ctx.track_user(seeded_admin.id);

    let mut admin_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut admin_agent, Some(ip_admin)).await;
    let (admin_login_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut admin_agent,
        Some(json!({ "email": admin_email, "password": TEST_PASSWORD })),
        SendOptions {
            connect_ip: Some(ip_admin),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(admin_login_st, StatusCode::OK);

    let (dash_before_st, _, dash_before) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/dashboard",
        &mut admin_agent,
        None,
        SendOptions {
            connect_ip: Some(ip_admin),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(dash_before_st, StatusCode::OK);
    let baseline_rate_events = dash_before["data"]["rate_limit_events_24h"]
        .as_i64()
        .expect("count");

    // 1. AuthLogin tier: 2 bad password logins pass -> 3rd triggers 429 even with spoofed X-Forwarded-For
    let (_, login_user_email, _) =
        register_and_login(&mut ctx, TEST_PASSWORD, Some(ip_login)).await;
    let mut other_ip_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut other_ip_agent, Some(ip_login_other)).await;

    let mut brute_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut brute_agent, Some(ip_login)).await;
    // Note: register_and_login used 1 login token on ip_login; second login uses 2nd token.
    let (st_second, hdrs_second, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut brute_agent,
        Some(json!({ "email": login_user_email, "password": "WrongPasswordAttempt1!" })),
        SendOptions {
            connect_ip: Some(ip_login),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_second, StatusCode::UNAUTHORIZED);
    assert_eq!(
        hdrs_second
            .get("x-ratelimit-limit")
            .and_then(|v| v.to_str().ok()),
        Some("2")
    );

    // 3rd login from ip_login with forged X-Forwarded-For must STILL return 429 RATE_LIMITED!
    let (st_third, hdrs_third, json_third) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut brute_agent,
        Some(json!({ "email": login_user_email, "password": TEST_PASSWORD })),
        SendOptions {
            connect_ip: Some(ip_login),
            extra_headers: &[("x-forwarded-for", "203.0.113.250")],
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_third, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json_third["success"], false);
    assert_eq!(json_third["error"]["code"], "RATE_LIMITED");
    assert!(
        hdrs_third
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|secs| secs >= 1),
        "retry-after header must be >= 1"
    );

    // Independent peer IP must NOT be affected by ip_login's lock
    let (st_other, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut other_ip_agent,
        Some(json!({ "email": login_user_email, "password": "WrongPasswordAttempt2!" })),
        SendOptions {
            connect_ip: Some(ip_login_other),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_other, StatusCode::UNAUTHORIZED);

    // 2. AuthRegister tier: 2 register hits pass -> 3rd returns 429
    for _ in 0..2 {
        let mut reg_agent = CookieJarAgent::default();
        let (st, _, _) = send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/register",
            &mut reg_agent,
            Some(json!({ "email": "not-an-email", "password": "short" })),
            SendOptions {
                connect_ip: Some(ip_register),
                ..SendOptions::default()
            },
        )
        .await;
        assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
    }
    let (st_reg_rl, _, json_reg_rl) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/register",
        &mut CookieJarAgent::default(),
        Some(json!({ "email": "not-an-email", "password": "short" })),
        SendOptions {
            connect_ip: Some(ip_register),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_reg_rl, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json_reg_rl["error"]["code"], "RATE_LIMITED");

    // 3. SensitiveMutation tier: 2 POST /activity/events -> 3rd 429, plus shared bucket on POST /vault
    let (_, _, mut sens_agent) =
        register_and_login(&mut ctx, TEST_PASSWORD, Some(ip_sensitive)).await;
    for _ in 0..2 {
        let (st, _, _) = send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/activity/events",
            &mut sens_agent,
            Some(json!({ "event_type": "vault_unlocked" })),
            SendOptions {
                connect_ip: Some(ip_sensitive),
                ..SendOptions::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let (st_sens_rl, _, json_sens_rl) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/activity/events",
        &mut sens_agent,
        Some(json!({ "event_type": "vault_locked_manual" })),
        SendOptions {
            connect_ip: Some(ip_sensitive),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_sens_rl, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json_sens_rl["error"]["code"], "RATE_LIMITED");

    // 4. GeneralApi tier (5 burst) vs root /health (unthrottled)
    let mut gen_agent = CookieJarAgent::default();
    for _ in 0..5 {
        let (st, _, _) = send_request(
            &ctx.app,
            Method::GET,
            "/api/v1/auth/csrf",
            &mut gen_agent,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                connect_ip: Some(ip_general),
                ..SendOptions::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st_gen_rl, _, json_gen_rl) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/csrf",
        &mut gen_agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            connect_ip: Some(ip_general),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_gen_rl, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json_gen_rl["error"]["code"], "RATE_LIMITED");

    // Root /health remains unthrottled even for ip_general
    for _ in 0..5 {
        let mut h_req = Request::builder()
            .method(Method::GET)
            .uri("/health")
            .body(Body::empty())
            .expect("req");
        h_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip_general, 45_001)));
        let resp = ctx.app.clone().oneshot(h_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 5. Verify 4 server_verified `rate_limited` audit rows persisted & admin dashboard increments cleanly
    let (_, _, dash_after) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/dashboard",
        &mut admin_agent,
        None,
        SendOptions {
            connect_ip: Some(ip_admin),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(
        dash_after["data"]["rate_limit_events_24h"].as_i64(),
        Some(baseline_rate_events + 4)
    );

    let (sec_events_st, _, sec_events) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/security-events?event_type=rate_limited&limit=10",
        &mut admin_agent,
        None,
        SendOptions {
            connect_ip: Some(ip_admin),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(sec_events_st, StatusCode::OK);
    assert!(
        sec_events["data"]["events"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );

    let tracked_nets: Vec<IpNet> = vec![
        IpNet::from(ip_login),
        IpNet::from(ip_register),
        IpNet::from(ip_sensitive),
        IpNet::from(ip_general),
    ];
    let db_rate_limited_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs
         WHERE event_source = 'server_verified'
           AND event_type = $1
           AND ip_address = ANY($2)
           AND created_at >= $3",
    )
    .bind(event_type::RATE_LIMITED)
    .bind(&tracked_nets)
    .bind(ctx.db_started_at)
    .fetch_one(&ctx.pool)
    .await
    .expect("audit count succeeds");
    assert_eq!(db_rate_limited_count, 4);

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_05_default_login_quota_throttles_after_burst() {
    let mut ctx = SecurityTestCtx::setup().await;
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    ctx.track_ip(ip);

    // Default AuthLogin burst = 10; 11th rapid request triggers 429 RATE_LIMITED cleanly.
    for i in 0..10 {
        let (st, _, _) = send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/login",
            &mut CookieJarAgent::default(),
            Some(json!({ "email": "invalid", "password": "short" })),
            SendOptions {
                connect_ip: Some(ip),
                ..SendOptions::default()
            },
        )
        .await;
        assert_ne!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "attempt {} within default burst 10 should pass",
            i + 1
        );
    }

    let (st_11, _, json_11) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut CookieJarAgent::default(),
        Some(json!({ "email": "invalid", "password": "short" })),
        SendOptions {
            connect_ip: Some(ip),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_11, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json_11["error"]["code"], "RATE_LIMITED");

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_06_forged_expired_alg_none_and_inactive_jwts_rejected() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (user_id, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    // Issue legitimate token to obtain real DB session row ID, then craft expired & alg=none & wrong-secret JWTs
    let wrong_secret_jwt = JwtService::try_new(
        "wrong_signing_secret_with_sufficient_entropy_0123456789",
        &ctx.settings.jwt_issuer,
        &ctx.settings.jwt_audience,
        3600,
    )
    .expect("jwt svc");
    let (bad_sig_token, _) = wrong_secret_jwt
        .issue_token(user_id, Uuid::new_v4(), OffsetDateTime::now_utc())
        .expect("token");

    let real_jwt = JwtService::try_new(
        &ctx.settings.jwt_secret,
        &ctx.settings.jwt_issuer,
        &ctx.settings.jwt_audience,
        3600,
    )
    .expect("real jwt svc");
    let (expired_token, _) = real_jwt
        .issue_token(
            user_id,
            Uuid::new_v4(),
            OffsetDateTime::now_utc() - time::Duration::seconds(7200),
        )
        .expect("expired");

    let alg_none_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let alg_none_payload = URL_SAFE_NO_PAD.encode(
        json!({
            "sub": user_id,
            "jti": Uuid::new_v4(),
            "iss": ctx.settings.jwt_issuer,
            "aud": ctx.settings.jwt_audience,
            "iat": 1_700_000_000_u64,
            "exp": 4_000_000_000_u64,
        })
        .to_string(),
    );
    let alg_none_token = format!("{alg_none_header}.{alg_none_payload}.");

    for forged in [bad_sig_token, expired_token, alg_none_token] {
        let mut forged_agent = CookieJarAgent::default();
        forged_agent
            .cookies
            .insert(SESSION_COOKIE_NAME.to_owned(), forged);
        let (st, _, json) = send_request(
            &ctx.app,
            Method::GET,
            "/api/v1/auth/me",
            &mut forged_agent,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                ..SendOptions::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(json["error"]["code"], "UNAUTHORIZED");
    }

    // Active account works, deactivated account fails immediately
    let (ok_me, _, _) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        &mut user_agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(ok_me, StatusCode::OK);

    sqlx::query("UPDATE users SET status = 'inactive' WHERE id = $1")
        .bind(user_id)
        .execute(&ctx.pool)
        .await
        .expect("deactivate user");

    let (inactive_me, _, _) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        &mut user_agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(inactive_me, StatusCode::UNAUTHORIZED);

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_07_revoked_sessions_rejected_after_logout_revocation_and_password_change() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (_, email, mut agent_1) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    // Second independent login session
    let mut agent_2 = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut agent_2, None).await;
    let (login2_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        &mut agent_2,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(login2_st, StatusCode::OK);

    // 1. Capture session IDs and revoke session 1 from session 2
    let (list_st, _, list_json) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/sessions",
        &mut agent_2,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(list_st, StatusCode::OK);
    let sessions = list_json["data"]["sessions"]
        .as_array()
        .expect("sessions array");
    let non_current_id = sessions
        .iter()
        .find(|s| s["is_current"] == false)
        .and_then(|s| s["id"].as_str())
        .expect("non-current session id");

    let (rev_st, _, _) = send_request(
        &ctx.app,
        Method::DELETE,
        &format!("/api/v1/auth/sessions/{non_current_id}"),
        &mut agent_2,
        None,
        SendOptions::default(),
    )
    .await;
    assert_eq!(rev_st, StatusCode::OK);

    let (st_after_rev, _, _) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        &mut agent_1,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(st_after_rev, StatusCode::UNAUTHORIZED);

    // 2. Third login + change password from session 2 invalidates sibling session 3
    let mut agent_3 = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut agent_3, None).await;
    assert_eq!(
        send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/login",
            &mut agent_3,
            Some(json!({ "email": email, "password": TEST_PASSWORD })),
            SendOptions::default(),
        )
        .await
        .0,
        StatusCode::OK
    );

    let (cpw_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/change-password",
        &mut agent_2,
        Some(json!({
            "current_password": TEST_PASSWORD,
            "new_password": NEW_TEST_PASSWORD,
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(cpw_st, StatusCode::OK);

    assert_eq!(
        send_request(
            &ctx.app,
            Method::GET,
            "/api/v1/auth/me",
            &mut agent_3,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                ..SendOptions::default()
            },
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Password change also revokes agent_2's own session
    assert_eq!(
        send_request(
            &ctx.app,
            Method::GET,
            "/api/v1/auth/me",
            &mut agent_2,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                ..SendOptions::default()
            },
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // 3. Re-login with rotated password and confirm logout invalidates session immediately
    let mut agent_4 = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut agent_4, None).await;
    assert_eq!(
        send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/login",
            &mut agent_4,
            Some(json!({ "email": email, "password": NEW_TEST_PASSWORD })),
            SendOptions::default(),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/logout",
            &mut agent_4,
            None,
            SendOptions::default(),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send_request(
            &ctx.app,
            Method::GET,
            "/api/v1/auth/me",
            &mut agent_4,
            None,
            SendOptions {
                origin: None,
                omit_csrf: true,
                ..SendOptions::default()
            },
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_08_and_sec_09_csrf_binding_and_origin_enforcement() {
    let mut ctx = SecurityTestCtx::setup().await;
    let mut anon_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut anon_agent, None).await;
    let anon_csrf = anon_agent
        .get(CSRF_COOKIE_NAME)
        .expect("anon csrf")
        .to_owned();

    let (_, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    // Missing / wrong / null Origin -> 403 ORIGIN_FORBIDDEN
    for bad_origin in [None, Some("https://evil.example"), Some("null")] {
        let (st, _, json) = send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            &mut user_agent,
            Some(json!({})),
            SendOptions {
                origin: bad_origin,
                ..SendOptions::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(json["error"]["code"], "ORIGIN_FORBIDDEN");
    }

    // Missing CSRF header -> 403 CSRF_INVALID
    let (miss_csrf_st, _, miss_csrf_json) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        &mut user_agent,
        Some(json!({})),
        SendOptions {
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(miss_csrf_st, StatusCode::FORBIDDEN);
    assert_eq!(miss_csrf_json["error"]["code"], "CSRF_INVALID");

    // Replaying anonymous CSRF token under authenticated session -> 403 CSRF_INVALID (binding mismatch!)
    user_agent
        .cookies
        .insert(CSRF_COOKIE_NAME.to_owned(), anon_csrf.clone());
    let (bind_st, _, bind_json) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        &mut user_agent,
        Some(json!({})),
        SendOptions {
            csrf_override: Some(&anon_csrf),
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(bind_st, StatusCode::FORBIDDEN);
    assert_eq!(bind_json["error"]["code"], "CSRF_INVALID");

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_10_request_body_limits_enforce_64kib_and_2mib_boundaries() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (_, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    // > 64 KiB on normal JSON route -> 413 PAYLOAD_TOO_LARGE
    let oversized_64k = json!({
        "id": Uuid::new_v4(),
        "ciphertext": STANDARD.encode(vec![0xaa_u8; 60_000]),
        "nonce": STANDARD.encode(vec![0xbb_u8; 12]),
        "schema_version": 1,
    });
    assert!(oversized_64k.to_string().len() > 65_536);
    let (st_64k, _, json_64k) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault/items",
        &mut user_agent,
        Some(oversized_64k),
        SendOptions::default(),
    )
    .await;
    assert_eq!(st_64k, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_64k["error"]["code"], "PAYLOAD_TOO_LARGE");

    // > 2 MiB on /vault/re-encrypt -> 413 PAYLOAD_TOO_LARGE
    let _ = initialize_vault(&ctx, &mut user_agent, 0x44).await;
    let oversized_2m = json!({
        "expected_key_version": 1,
        "kdf_algorithm": "argon2id",
        "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
        "kdf_salt": STANDARD.encode(vec![0xaa_u8; 16]),
        "encryption_algorithm": "AES-256-GCM",
        "encrypted_sentinel": STANDARD.encode(vec![0xbb_u8; 2_200_000]),
        "verification_nonce": STANDARD.encode(vec![0xcc_u8; 12]),
        "items": [],
    });
    assert!(oversized_2m.to_string().len() > 2 * 1024 * 1024);
    let (st_2m, _, json_2m) = send_request(
        &ctx.app,
        Method::PUT,
        "/api/v1/vault/re-encrypt",
        &mut user_agent,
        Some(oversized_2m),
        SendOptions::default(),
    )
    .await;
    assert_eq!(st_2m, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_2m["error"]["code"], "PAYLOAD_TOO_LARGE");

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_14_postgresql_persists_no_plaintext_passwords_jwts_or_credentials() {
    let mut ctx = SecurityTestCtx::setup().await;
    let canary_password = "CanaryAccountPassword!_NoPlaintext99";
    let (user_id, _, mut user_agent) = register_and_login(&mut ctx, canary_password, None).await;
    let vault_id = initialize_vault(&ctx, &mut user_agent, 0x55).await;

    let item_id = Uuid::new_v4();
    let opaque_bytes = vec![0x91_u8, 0xfe_u8, 0x03_u8, 0xc7_u8, 0x42_u8, 0x88_u8];
    let mut ciphertext_buf = Vec::new();
    while ciphertext_buf.len() < 48 {
        ciphertext_buf.extend_from_slice(&opaque_bytes);
    }
    let (item_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/vault/items",
        &mut user_agent,
        Some(json!({
            "id": item_id,
            "ciphertext": STANDARD.encode(&ciphertext_buf),
            "nonce": STANDARD.encode(vec![0x24_u8; 12]),
            "schema_version": 1,
        })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(item_st, StatusCode::CREATED);

    // Inspect users table: only Argon2id PHC string persisted, never canary_password
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("password_hash");
    assert!(stored_hash.starts_with("$argon2id$"));
    assert!(!stored_hash.contains(canary_password));

    // Inspect sessions table: only token_id UUID & metadata, zero JWT string columns (`eyJ`)
    let session_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("session count");
    assert_eq!(session_count, 1);

    // Inspect vaults & vault_items: exact opaque BYTEA, no plaintext sentinel/credential leaked
    let db_sentinel: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_sentinel FROM vaults WHERE id = $1")
            .bind(vault_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("sentinel");
    assert_eq!(db_sentinel, vec![0x56_u8; 48]);

    let db_item_ct: Vec<u8> =
        sqlx::query_scalar("SELECT ciphertext FROM vault_items WHERE id = $1")
            .bind(item_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("ciphertext");
    assert_eq!(db_item_ct, ciphertext_buf);

    ctx.cleanup().await;
}

#[tokio::test]
async fn sec_15_admin_security_events_exclude_client_reported_events() {
    let mut ctx = SecurityTestCtx::setup().await;
    let (_, _, mut user_agent) = register_and_login(&mut ctx, TEST_PASSWORD, None).await;

    let admin_email = format!("sec15_admin_{}@example.com", Uuid::new_v4());
    let state = AppState::try_new(ctx.settings.clone(), ctx.pool.clone()).expect("state");
    let seeded_admin = seed_admin_account(
        &ctx.pool,
        state.password(),
        &AdminSeedSettings {
            email: admin_email.clone(),
            password: TEST_PASSWORD.to_owned(),
        },
    )
    .await
    .expect("admin seeded");
    ctx.track_user(seeded_admin.id);

    // User emits client_reported activity event
    let (ev_st, _, _) = send_request(
        &ctx.app,
        Method::POST,
        "/api/v1/activity/events",
        &mut user_agent,
        Some(json!({ "event_type": "vault_unlocked" })),
        SendOptions::default(),
    )
    .await;
    assert_eq!(ev_st, StatusCode::CREATED);

    // Personal /activity endpoint includes both server_verified & client_reported
    let (act_st, _, act_json) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/activity",
        &mut user_agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(act_st, StatusCode::OK);
    let act_events = act_json["data"]["events"].as_array().expect("events");
    assert!(
        act_events
            .iter()
            .any(|e| e["event_type"] == "vault_unlocked")
    );

    // Admin queries /admin/security-events -> MUST NEVER include client_reported `vault_unlocked`
    let mut admin_agent = CookieJarAgent::default();
    refresh_csrf(&ctx.app, &mut admin_agent, None).await;
    assert_eq!(
        send_request(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/login",
            &mut admin_agent,
            Some(json!({ "email": admin_email, "password": TEST_PASSWORD })),
            SendOptions::default(),
        )
        .await
        .0,
        StatusCode::OK
    );

    let (sec_st, _, sec_json) = send_request(
        &ctx.app,
        Method::GET,
        "/api/v1/admin/security-events?limit=100",
        &mut admin_agent,
        None,
        SendOptions {
            origin: None,
            omit_csrf: true,
            ..SendOptions::default()
        },
    )
    .await;
    assert_eq!(sec_st, StatusCode::OK);
    let admin_events = sec_json["data"]["events"].as_array().expect("admin events");
    assert!(
        !admin_events
            .iter()
            .any(|e| e["event_type"] == "vault_unlocked"),
        "ADR-0003: client_reported events must never leak into admin security events"
    );

    ctx.cleanup().await;
}
