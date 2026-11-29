use std::collections::HashMap;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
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
use securevault_backend::repositories::audit_logs::event_type;
use securevault_backend::services::auth::seed_admin_account;
use securevault_backend::services::csrf::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME};
use securevault_backend::services::password::PasswordService;
use securevault_backend::state::AppState;

const DEV_ORIGIN: &str = "http://localhost:5173";
const TEST_ACCOUNT_PASSWORD: &str = "CorrectHorseBatteryStaple1!";

struct VaultTestCtx {
    pool: PgPool,
    app: Router,
    created_users: Vec<Uuid>,
}

impl VaultTestCtx {
    async fn setup() -> Self {
        let settings = Settings::from_env().expect(".env settings load");
        let pool = connect_pool(&settings.database_url)
            .await
            .expect("PostgreSQL connects");
        run_migrations(&pool)
            .await
            .expect("migrations apply cleanly");
        let state = AppState::try_new(settings, pool.clone()).expect("AppState builds");
        let app = build_router(state).expect("router builds");

        Self {
            pool,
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
    fn ingest(&mut self, headers: &axum::http::HeaderMap) {
        for val in headers.get_all(SET_COOKIE) {
            let s = val.to_str().expect("Set-Cookie UTF-8");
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
        self.cookies.get(CSRF_COOKIE_NAME).map(String::as_str)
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
        .expect("collects")
        .to_bytes();
    let json: Value = serde_json::from_slice(&bytes).expect("valid JSON");
    (status, json)
}

async fn create_authenticated_user(ctx: &mut VaultTestCtx) -> (Uuid, CookieAgent) {
    let email = format!("vaultuser_{}@example.com", Uuid::new_v4());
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
        Some(json!({ "email": email, "password": TEST_ACCOUNT_PASSWORD })),
    )
    .await;
    assert_eq!(reg_status, StatusCode::CREATED);
    let user_id =
        Uuid::parse_str(reg_json["data"]["id"].as_str().expect("id")).expect("valid UUID");
    ctx.track_user(user_id);

    let (login_status, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "email": email, "password": TEST_ACCOUNT_PASSWORD })),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK);

    (user_id, agent)
}

fn valid_vault_init_payload(seed_byte: u8) -> Value {
    json!({
        "kdf_algorithm": "argon2id",
        "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
        "kdf_salt": STANDARD.encode(vec![seed_byte; 16]),
        "encryption_algorithm": "AES-256-GCM",
        "encrypted_sentinel": STANDARD.encode(vec![seed_byte.wrapping_add(1); 48]),
        "verification_nonce": STANDARD.encode(vec![seed_byte.wrapping_add(2); 12]),
    })
}

fn valid_item_create_payload(id: Uuid, ciphertext_bytes: usize, byte_val: u8) -> Value {
    json!({
        "id": id,
        "ciphertext": STANDARD.encode(vec![byte_val; ciphertext_bytes]),
        "nonce": STANDARD.encode(vec![byte_val.wrapping_add(7); 12]),
        "schema_version": 1,
    })
}

#[tokio::test]
async fn vault_initialization_get_and_single_vault_invariant() {
    let mut ctx = VaultTestCtx::setup().await;
    let (user_id, mut agent) = create_authenticated_user(&mut ctx).await;

    // Uninitialized vault routes return 404 NOT_FOUND
    let (get_before, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(get_before, StatusCode::NOT_FOUND);

    let (items_before, _) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(items_before, StatusCode::NOT_FOUND);

    // Initialize vault -> 201 Created
    let init_payload = valid_vault_init_payload(0x11);
    let (init_status, init_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(init_payload.clone()),
    )
    .await;
    assert_eq!(init_status, StatusCode::CREATED);
    assert_eq!(init_json["data"]["user_id"], user_id.to_string());
    assert_eq!(init_json["data"]["key_version"], 1);
    assert_eq!(init_json["data"]["kdf_salt"], init_payload["kdf_salt"]);

    // /auth/me immediately reports has_vault = true
    let (me_status, me_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/me",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(me_status, StatusCode::OK);
    assert_eq!(me_json["data"]["has_vault"], true);

    // GET /api/v1/vault returns identical metadata
    let (get_after, get_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(get_after, StatusCode::OK);
    assert_eq!(get_json["data"]["id"], init_json["data"]["id"]);

    // Duplicate initialization rejected -> 409 CONFLICT
    let (dup_status, dup_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(valid_vault_init_payload(0x22)),
    )
    .await;
    assert_eq!(dup_status, StatusCode::CONFLICT);
    assert_eq!(dup_json["error"]["code"], "CONFLICT");

    // Server-verified audit log recorded with zero sentinel/salt secrets
    let (ev_type, meta): (String, Value) = sqlx::query_as(
        "SELECT event_type, metadata FROM audit_logs
         WHERE user_id = $1 AND event_type = $2",
    )
    .bind(user_id)
    .bind(event_type::VAULT_INITIALIZED)
    .fetch_one(&ctx.pool)
    .await
    .expect("vault_initialized audit event persisted");
    assert_eq!(ev_type, "vault_initialized");
    assert!(
        !meta
            .to_string()
            .contains(init_payload["kdf_salt"].as_str().expect("str"))
    );

    ctx.cleanup().await;
}

#[tokio::test]
async fn vault_item_crud_pagination_activity_and_audit_logs() {
    let mut ctx = VaultTestCtx::setup().await;
    let (user_id, mut agent) = create_authenticated_user(&mut ctx).await;

    let (init_status, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(valid_vault_init_payload(0x31)),
    )
    .await;
    assert_eq!(init_status, StatusCode::CREATED);

    let mut created_ids = Vec::new();
    for idx in 0..3_u8 {
        let item_id = Uuid::new_v4();
        let (st, created) = send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault/items",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(valid_item_create_payload(item_id, 64, 0x40 + idx)),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(created["data"]["id"], item_id.to_string());
        assert_eq!(created["data"]["user_id"], user_id.to_string());
        created_ids.push(item_id);
    }

    // Duplicate item UUID rejected with 409 CONFLICT
    let (dup_item_st, dup_item_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault/items",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(valid_item_create_payload(created_ids[0], 64, 0x99)),
    )
    .await;
    assert_eq!(dup_item_st, StatusCode::CONFLICT);
    assert_eq!(dup_item_json["error"]["code"], "CONFLICT");

    // Bounded pagination works and invalid query params return 400 VALIDATION_ERROR
    let (page1_st, page1) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items?limit=2&offset=0",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(page1_st, StatusCode::OK);
    assert_eq!(page1["data"]["items"].as_array().expect("arr").len(), 2);

    let (page2_st, page2) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items?limit=2&offset=2",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(page2_st, StatusCode::OK);
    assert_eq!(page2["data"]["items"].as_array().expect("arr").len(), 1);

    for bad_q in [
        "/api/v1/vault/items?limit=0",
        "/api/v1/vault/items?limit=501",
        "/api/v1/vault/items?offset=-1",
        "/api/v1/vault/items?limit=abc",
        "/api/v1/vault/items?sort=user_id",
    ] {
        let (st, json) = send(&ctx.app, Method::GET, bad_q, None, &mut agent, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri={bad_q}");
        assert_eq!(json["error"]["code"], "VALIDATION_ERROR");
    }

    // Retrieve + Update + Delete single item
    let target_id = created_ids[1];
    let updated_ciphertext = STANDARD.encode(vec![0xaa_u8; 96]);
    let updated_nonce = STANDARD.encode(vec![0xbb_u8; 12]);
    let (upd_st, upd_json) = send(
        &ctx.app,
        Method::PUT,
        &format!("/api/v1/vault/items/{target_id}"),
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({
            "ciphertext": updated_ciphertext,
            "nonce": updated_nonce,
            "schema_version": 1
        })),
    )
    .await;
    assert_eq!(upd_st, StatusCode::OK);
    assert_eq!(upd_json["data"]["ciphertext"], updated_ciphertext);

    let (get_st, get_json) = send(
        &ctx.app,
        Method::GET,
        &format!("/api/v1/vault/items/{target_id}"),
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(get_st, StatusCode::OK);
    assert_eq!(get_json["data"]["nonce"], updated_nonce);

    let (del_st, _) = send(
        &ctx.app,
        Method::DELETE,
        &format!("/api/v1/vault/items/{target_id}"),
        Some(DEV_ORIGIN),
        &mut agent,
        None,
    )
    .await;
    assert_eq!(del_st, StatusCode::OK);

    let (after_del_st, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/api/v1/vault/items/{target_id}"),
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(after_del_st, StatusCode::NOT_FOUND);

    // Client-reported activity allowlist + GET /api/v1/activity
    let (act_ok_st, act_ok_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/activity/events",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "event_type": "vault_unlocked" })),
    )
    .await;
    assert_eq!(act_ok_st, StatusCode::CREATED);
    assert_eq!(act_ok_json["data"]["event_source"], "client_reported");

    let (act_bad_st, act_bad_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/activity/events",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({ "event_type": "admin_user_status_changed" })),
    )
    .await;
    assert_eq!(act_bad_st, StatusCode::BAD_REQUEST);
    assert_eq!(act_bad_json["error"]["code"], "VALIDATION_ERROR");

    let (act_list_st, act_list_json) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/activity?limit=50&offset=0",
        None,
        &mut agent,
        None,
    )
    .await;
    assert_eq!(act_list_st, StatusCode::OK);
    let types: Vec<&str> = act_list_json["data"]["events"]
        .as_array()
        .expect("events array")
        .iter()
        .filter_map(|e| e["event_type"].as_str())
        .collect();
    assert!(types.contains(&event_type::VAULT_ITEM_CREATED));
    assert!(types.contains(&event_type::VAULT_ITEM_UPDATED));
    assert!(types.contains(&event_type::VAULT_ITEM_DELETED));
    assert!(types.contains(&"vault_unlocked"));
    assert!(!act_list_json.to_string().contains(&updated_ciphertext));

    ctx.cleanup().await;
}

#[tokio::test]
async fn owasp_a01_cross_user_isolation_and_admin_prohibition() {
    let mut ctx = VaultTestCtx::setup().await;
    let (_, mut user_a) = create_authenticated_user(&mut ctx).await;
    let (user_b_id, mut user_b) = create_authenticated_user(&mut ctx).await;

    // Initialize both vaults and create an item in each
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut user_a,
            Some(valid_vault_init_payload(0x11))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut user_b,
            Some(valid_vault_init_payload(0x22))
        )
        .await
        .0,
        StatusCode::CREATED
    );

    let item_a_id = Uuid::new_v4();
    let item_b_id = Uuid::new_v4();
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault/items",
            Some(DEV_ORIGIN),
            &mut user_a,
            Some(valid_item_create_payload(item_a_id, 48, 0x51))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault/items",
            Some(DEV_ORIGIN),
            &mut user_b,
            Some(valid_item_create_payload(item_b_id, 48, 0x61))
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Cross-user read, update, and delete return non-disclosing 404 NOT_FOUND
    for (method, as_user_b, target_item, body) in [
        (Method::GET, true, item_a_id, None),
        (
            Method::PUT,
            false,
            item_b_id,
            Some(json!({
                "ciphertext": STANDARD.encode(vec![0xff_u8; 48]),
                "nonce": STANDARD.encode(vec![0xee_u8; 12]),
                "schema_version": 1
            })),
        ),
        (Method::DELETE, false, item_b_id, None),
    ] {
        let agent_ref = if as_user_b { &mut user_b } else { &mut user_a };
        let (st, json) = send(
            &ctx.app,
            method,
            &format!("/api/v1/vault/items/{target_item}"),
            Some(DEV_ORIGIN),
            agent_ref,
            body,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        assert_eq!(json["error"]["code"], "NOT_FOUND");
    }

    // Cross-user item B remains intact when listed by User B
    let (b_list_st, b_list) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items",
        None,
        &mut user_b,
        None,
    )
    .await;
    assert_eq!(b_list_st, StatusCode::OK);
    let b_items = b_list["data"]["items"].as_array().expect("items");
    assert_eq!(b_items.len(), 1);
    assert_eq!(b_items[0]["id"], item_b_id.to_string());
    assert_eq!(b_items[0]["user_id"], user_b_id.to_string());

    // Random non-existent UUID returns 404 NOT_FOUND
    let (missing_st, _) = send(
        &ctx.app,
        Method::GET,
        &format!("/api/v1/vault/items/{}", Uuid::new_v4()),
        None,
        &mut user_a,
        None,
    )
    .await;
    assert_eq!(missing_st, StatusCode::NOT_FOUND);

    // Administrator role is strictly prohibited from every /vault* route and /activity/events (403)
    let pwd_svc = PasswordService::try_new().expect("pwd svc");
    let admin_email = format!("vaultadmin_{}@example.com", Uuid::new_v4());
    let admin_pwd = "AdminIsolationTest123!";
    let admin_row = seed_admin_account(
        &ctx.pool,
        &pwd_svc,
        &AdminSeedSettings {
            email: admin_email.clone(),
            password: admin_pwd.to_owned(),
        },
    )
    .await
    .expect("admin seeds");
    ctx.track_user(admin_row.id);

    let mut admin_agent = CookieAgent::default();
    let _ = send(
        &ctx.app,
        Method::GET,
        "/api/v1/auth/csrf",
        None,
        &mut admin_agent,
        None,
    )
    .await;
    let (ad_login, _) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/auth/login",
        Some(DEV_ORIGIN),
        &mut admin_agent,
        Some(json!({ "email": admin_email, "password": admin_pwd })),
    )
    .await;
    assert_eq!(ad_login, StatusCode::OK);

    for (method, uri, body) in [
        (Method::GET, "/api/v1/vault", None),
        (
            Method::POST,
            "/api/v1/vault",
            Some(valid_vault_init_payload(0x71)),
        ),
        (Method::GET, "/api/v1/vault/items", None),
        (
            Method::POST,
            "/api/v1/vault/items",
            Some(valid_item_create_payload(Uuid::new_v4(), 48, 0x72)),
        ),
        (
            Method::GET,
            "/api/v1/vault/items/00000000-0000-4000-8000-000000000001",
            None,
        ),
        (
            Method::PUT,
            "/api/v1/vault/items/00000000-0000-4000-8000-000000000001",
            Some(json!({
                "ciphertext": STANDARD.encode(vec![0x73_u8; 48]),
                "nonce": STANDARD.encode(vec![0x74_u8; 12]),
                "schema_version": 1
            })),
        ),
        (
            Method::DELETE,
            "/api/v1/vault/items/00000000-0000-4000-8000-000000000001",
            None,
        ),
        (
            Method::PUT,
            "/api/v1/vault/re-encrypt",
            Some(json!({
                "expected_key_version": 1,
                "kdf_algorithm": "argon2id",
                "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
                "kdf_salt": STANDARD.encode(vec![0x75_u8; 16]),
                "encrypted_sentinel": STANDARD.encode(vec![0x76_u8; 48]),
                "verification_nonce": STANDARD.encode(vec![0x77_u8; 12]),
                "items": []
            })),
        ),
        (
            Method::POST,
            "/api/v1/activity/events",
            Some(json!({ "event_type": "vault_unlocked" })),
        ),
    ] {
        let (st, json) = send(
            &ctx.app,
            method,
            uri,
            Some(DEV_ORIGIN),
            &mut admin_agent,
            body,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "admin must be forbidden on {uri}"
        );
        assert_eq!(json["error"]["code"], "FORBIDDEN");
    }

    ctx.cleanup().await;
}

#[tokio::test]
async fn owasp_a04_a05_payload_validation_sqli_unexpected_fields_and_body_limits() {
    let mut ctx = VaultTestCtx::setup().await;
    let (_, mut agent) = create_authenticated_user(&mut ctx).await;

    // 1. Reject invalid KDF / Base64 / byte bounds before vault creation
    let mut bad_kdf = valid_vault_init_payload(0x11);
    bad_kdf["kdf_params"]["memory_kib"] = json!(1024);
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(bad_kdf)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let mut bad_salt = valid_vault_init_payload(0x11);
    bad_salt["kdf_salt"] = json!(STANDARD.encode(vec![0x11_u8; 15]));
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(bad_salt)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Unexpected master_password / plaintext fields rejected by deny_unknown_fields
    let mut with_master = valid_vault_init_payload(0x11);
    with_master["master_password"] = json!("MustNeverBeAccepted123!");
    let (unknown_st, unknown_json) = send(
        &ctx.app,
        Method::POST,
        "/api/v1/vault",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(with_master),
    )
    .await;
    assert_eq!(unknown_st, StatusCode::BAD_REQUEST);
    assert_eq!(unknown_json["error"]["code"], "VALIDATION_ERROR");

    // Initialize valid vault
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(valid_vault_init_payload(0x11))
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // 2. Reject bad item ciphertext/nonce/Base64/UUIDv4/schema_version/unknown fields
    let valid_id = Uuid::new_v4();
    let bad_item_cases = vec![
        valid_item_create_payload(Uuid::nil(), 48, 0x01), // Non-v4 UUID
        valid_item_create_payload(valid_id, 15, 0x01),    // < 16 bytes
        valid_item_create_payload(valid_id, 16_385, 0x01), // > 16 KiB
        json!({
            "id": valid_id,
            "ciphertext": "url-safe_invalid-base64",
            "nonce": STANDARD.encode(vec![0x01_u8; 12]),
            "schema_version": 1
        }),
        json!({
            "id": valid_id,
            "ciphertext": STANDARD.encode(vec![0x01_u8; 48]),
            "nonce": STANDARD.encode(vec![0x01_u8; 11]),
            "schema_version": 1
        }),
        json!({
            "id": valid_id,
            "ciphertext": STANDARD.encode(vec![0x01_u8; 48]),
            "nonce": STANDARD.encode(vec![0x01_u8; 12]),
            "schema_version": 2
        }),
        json!({
            "id": valid_id,
            "ciphertext": STANDARD.encode(vec![0x01_u8; 48]),
            "nonce": STANDARD.encode(vec![0x01_u8; 12]),
            "schema_version": 1,
            "password": "plaintext_must_be_rejected"
        }),
    ];
    for payload in bad_item_cases {
        let (st, json) = send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault/items",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(payload),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"]["code"], "VALIDATION_ERROR");
    }

    // 3. SQL injection strings in path/query rejected cleanly as VALIDATION_ERROR
    for uri in [
        "/api/v1/vault/items/'%20OR%201=1;--",
        "/api/v1/vault/items?limit=1;DROP%20TABLE%20vault_items",
    ] {
        let (st, json) = send(&ctx.app, Method::GET, uri, None, &mut agent, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "uri={uri}");
        assert_eq!(json["error"]["code"], "VALIDATION_ERROR");
    }

    // 4. Default 64 KiB cap blocks > 64 KiB on /vault/items with 413 PAYLOAD_TOO_LARGE
    let oversized_item_body = json!({
        "id": Uuid::new_v4(),
        "ciphertext": "A".repeat(70_000),
        "nonce": STANDARD.encode(vec![0x01_u8; 12]),
        "schema_version": 1
    })
    .to_string();
    let req_413 = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/vault/items")
        .header(ORIGIN, DEV_ORIGIN)
        .header(COOKIE, agent.cookie_header().expect("cookies"))
        .header(CSRF_HEADER_NAME, agent.csrf().expect("csrf"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, oversized_item_body.len())
        .body(Body::from(oversized_item_body))
        .expect("builds");
    let resp_413 = ctx.app.clone().oneshot(req_413).await.expect("responds");
    assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 5. > 2 MiB on /vault/re-encrypt returns 413 PAYLOAD_TOO_LARGE
    let huge_reencrypt_body = format!(
        "{{\"expected_key_version\":1,\"pad\":\"{}\"}}",
        "X".repeat(2_200_000)
    );
    let reenc_413 = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/vault/re-encrypt")
        .header(ORIGIN, DEV_ORIGIN)
        .header(COOKIE, agent.cookie_header().expect("cookies"))
        .header(CSRF_HEADER_NAME, agent.csrf().expect("csrf"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, huge_reencrypt_body.len())
        .body(Body::from(huge_reencrypt_body))
        .expect("builds");
    let reenc_413_resp = ctx.app.clone().oneshot(reenc_413).await.expect("responds");
    assert_eq!(reenc_413_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    ctx.cleanup().await;
}

#[tokio::test]
async fn owasp_a07_auth_csrf_and_atomic_reencryption_with_2mib_allowance() {
    let mut ctx = VaultTestCtx::setup().await;
    let (user_id, mut agent) = create_authenticated_user(&mut ctx).await;

    // Unauthenticated access rejected with 401 UNAUTHORIZED
    let mut anon = CookieAgent::default();
    assert_eq!(
        send(
            &ctx.app,
            Method::GET,
            "/api/v1/vault",
            None,
            &mut anon,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &ctx.app,
            Method::GET,
            "/api/v1/activity",
            None,
            &mut anon,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Bad Origin -> 403 ORIGIN_FORBIDDEN
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some("https://evil.example"),
            &mut agent,
            Some(valid_vault_init_payload(0x11))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Initialize vault & add 6 large items (~12 KiB base64 each -> ~72 KiB total > 64 KiB!)
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(valid_vault_init_payload(0x11))
        )
        .await
        .0,
        StatusCode::CREATED
    );

    let mut item_ids = Vec::new();
    for idx in 0..6_u8 {
        let id = Uuid::new_v4();
        let (st, _) = send(
            &ctx.app,
            Method::POST,
            "/api/v1/vault/items",
            Some(DEV_ORIGIN),
            &mut agent,
            Some(valid_item_create_payload(id, 9_000, 0x20 + idx)),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        item_ids.push(id);
    }

    // Re-encrypt failure 1: wrong expected_key_version -> 409 CONFLICT
    let rotated_items: Vec<Value> = item_ids
        .iter()
        .enumerate()
        .map(|(i, id)| {
            json!({
                "id": id,
                "ciphertext": STANDARD.encode(vec![0x80 + (i as u8); 9_000]),
                "nonce": STANDARD.encode(vec![0x90 + (i as u8); 12]),
                "schema_version": 1
            })
        })
        .collect();

    let (bad_ver_st, bad_ver_json) = send(
        &ctx.app,
        Method::PUT,
        "/api/v1/vault/re-encrypt",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({
            "expected_key_version": 99,
            "kdf_algorithm": "argon2id",
            "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
            "kdf_salt": STANDARD.encode(vec![0xaa_u8; 16]),
            "encrypted_sentinel": STANDARD.encode(vec![0xbb_u8; 48]),
            "verification_nonce": STANDARD.encode(vec![0xcc_u8; 12]),
            "items": rotated_items
        })),
    )
    .await;
    assert_eq!(bad_ver_st, StatusCode::CONFLICT);
    assert_eq!(bad_ver_json["error"]["code"], "CONFLICT");

    // Re-encrypt failure 2: incomplete item set (missing one item) -> 409 CONFLICT
    let (partial_st, _) = send(
        &ctx.app,
        Method::PUT,
        "/api/v1/vault/re-encrypt",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(json!({
            "expected_key_version": 1,
            "kdf_algorithm": "argon2id",
            "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
            "kdf_salt": STANDARD.encode(vec![0xaa_u8; 16]),
            "encrypted_sentinel": STANDARD.encode(vec![0xbb_u8; 48]),
            "verification_nonce": STANDARD.encode(vec![0xcc_u8; 12]),
            "items": &rotated_items[..5]
        })),
    )
    .await;
    assert_eq!(partial_st, StatusCode::CONFLICT);

    // Valid atomic re-encrypt > 64 KiB payload (allowed under 2 MiB limit) -> 200 OK, key_version = 2
    let reencrypt_payload = json!({
        "expected_key_version": 1,
        "kdf_algorithm": "argon2id",
        "kdf_params": { "memory_kib": 65_536, "iterations": 3, "parallelism": 1 },
        "kdf_salt": STANDARD.encode(vec![0xaa_u8; 16]),
        "encrypted_sentinel": STANDARD.encode(vec![0xbb_u8; 48]),
        "verification_nonce": STANDARD.encode(vec![0xcc_u8; 12]),
        "items": rotated_items
    });
    assert!(
        reencrypt_payload.to_string().len() > 65_536,
        "payload must exceed 64 KiB to prove dedicated 2 MiB limit"
    );

    let (ok_st, ok_json) = send(
        &ctx.app,
        Method::PUT,
        "/api/v1/vault/re-encrypt",
        Some(DEV_ORIGIN),
        &mut agent,
        Some(reencrypt_payload),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_json["data"]["key_version"], 2);
    assert_eq!(
        ok_json["data"]["kdf_salt"],
        STANDARD.encode(vec![0xaa_u8; 16])
    );

    // Verify all 6 items updated and vault_reencrypted audit event committed
    let (_, items_after) = send(
        &ctx.app,
        Method::GET,
        "/api/v1/vault/items",
        None,
        &mut agent,
        None,
    )
    .await;
    let first_ct = items_after["data"]["items"][0]["ciphertext"]
        .as_str()
        .expect("ct");
    let decoded_first = STANDARD.decode(first_ct).expect("valid b64");
    assert!(decoded_first[0] >= 0x80);

    let reenc_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE user_id = $1 AND event_type = $2",
    )
    .bind(user_id)
    .bind(event_type::VAULT_REENCRYPTED)
    .fetch_one(&ctx.pool)
    .await
    .expect("count succeeds");
    assert_eq!(reenc_events, 1);

    // Revoking session via logout immediately blocks /vault access (401 UNAUTHORIZED)
    assert_eq!(
        send(
            &ctx.app,
            Method::POST,
            "/api/v1/auth/logout",
            Some(DEV_ORIGIN),
            &mut agent,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &ctx.app,
            Method::GET,
            "/api/v1/vault",
            None,
            &mut agent,
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    ctx.cleanup().await;
}
