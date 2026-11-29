use ipnet::IpNet;
use securevault_backend::config::Settings;
use securevault_backend::database::health::check_readiness;
use securevault_backend::database::pool::{connect_lazy_pool, connect_pool, run_migrations};
use securevault_backend::errors::AppError;
use securevault_backend::models::{AuditLogRow, SessionRow, UserRow, VaultItemRow, VaultRow};
use securevault_backend::repositories::{begin_tx, map_sqlx_error};
use serde_json::json;
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use uuid::Uuid;

async fn setup_live_pool() -> PgPool {
    let settings = Settings::from_env().expect("valid .env settings required for DB tests");
    let pool = connect_pool(&settings.database_url)
        .await
        .expect("connect_pool succeeds against local Postgres");
    run_migrations(&pool)
        .await
        .expect("migrations apply cleanly");
    pool
}

async fn insert_test_user(tx: &mut Transaction<'_, Postgres>, email: &str, role: &str) -> Uuid {
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, status) VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(user_id)
    .bind(email)
    .bind("$argon2id$v=19$m=65536,t=3,p=1$placeholder$hash")
    .bind(role)
    .execute(&mut **tx)
    .await
    .expect("test user inserts cleanly");
    user_id
}

async fn insert_test_vault(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Uuid {
    let vault_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO vaults (
            id, user_id, kdf_algorithm, kdf_params, kdf_salt,
            encryption_algorithm, encrypted_sentinel, verification_nonce, key_version
        ) VALUES ($1, $2, 'argon2id', $3, $4, 'AES-256-GCM', $5, $6, 1)",
    )
    .bind(vault_id)
    .bind(user_id)
    .bind(json!({ "memory_kib": 65536, "iterations": 3, "parallelism": 1 }))
    .bind(vec![0x11_u8; 16])
    .bind(vec![0x22_u8; 48])
    .bind(vec![0x33_u8; 12])
    .execute(&mut **tx)
    .await
    .expect("test vault inserts cleanly");
    vault_id
}

#[tokio::test]
async fn migration_is_idempotent_and_creates_expected_tables_constraints_and_indexes() {
    let pool = setup_live_pool().await;

    // Running migrations a second time must be idempotent
    run_migrations(&pool)
        .await
        .expect("second migration run succeeds idempotently");

    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .expect("tables query succeeds");

    for expected in [
        "_sqlx_migrations",
        "audit_logs",
        "sessions",
        "users",
        "vault_items",
        "vaults",
    ] {
        assert!(
            tables.contains(&expected.to_owned()),
            "missing table `{expected}` in {tables:?}"
        );
    }

    let role_flags: (String, bool, bool, bool) = sqlx::query_as(
        "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole
         FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .expect("role flags query succeeds");

    assert_eq!(role_flags.0, "securevault_app");
    assert!(!role_flags.1, "app role must NOT be superuser");
    assert!(!role_flags.2, "app role must NOT have CREATEDB");
    assert!(!role_flags.3, "app role must NOT have CREATEROLE");

    let constraints: Vec<String> = sqlx::query_scalar(
        "SELECT conname FROM pg_constraint
         WHERE connamespace = 'public'::regnamespace
         ORDER BY conname",
    )
    .fetch_all(&pool)
    .await
    .expect("constraints query succeeds");

    for expected in [
        "uq_vaults_id_user_id",
        "fk_vault_items_vault_owner",
        "chk_users_email_normalized",
        "chk_vault_items_nonce_len",
        "chk_audit_logs_event_source",
    ] {
        assert!(
            constraints.contains(&expected.to_owned()),
            "missing constraint `{expected}`"
        );
    }

    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY indexname",
    )
    .fetch_all(&pool)
    .await
    .expect("indexes query succeeds");

    for expected in [
        "idx_vault_items_user_vault",
        "idx_sessions_user_active",
        "idx_audit_logs_user_created",
        "idx_audit_logs_source_type_created",
    ] {
        assert!(
            indexes.contains(&expected.to_owned()),
            "missing index `{expected}`"
        );
    }

    pool.close().await;
}

#[tokio::test]
async fn connection_pool_readiness_and_unreachable_failure_handled_safely() {
    let pool = setup_live_pool().await;
    check_readiness(&pool)
        .await
        .expect("live pool passes readiness check");
    pool.close().await;

    let broken_pool = connect_lazy_pool(
        "postgres://securevault_app:badsecret@127.0.0.1:59999/securevault_db",
        1,
    )
    .expect("lazy pool parses");
    let err = check_readiness(&broken_pool)
        .await
        .expect_err("unreachable DB must fail readiness");
    assert!(matches!(err, AppError::ServiceUnavailable(_)));
    assert_eq!(err.public_message(), "Database readiness check failed");
    broken_pool.close().await;
}

#[tokio::test]
async fn schema_integrity_and_composite_ownership_constraints_hold() {
    let pool = setup_live_pool().await;
    let mut tx = begin_tx(&pool).await.expect("transaction begins");

    let user_a_email = format!("phase04-a-{}@test.local", Uuid::new_v4());
    let user_b_email = format!("phase04-b-{}@test.local", Uuid::new_v4());

    let user_a = insert_test_user(&mut tx, &user_a_email, "user").await;
    let user_b = insert_test_user(&mut tx, &user_b_email, "user").await;

    // Typed UserRow mapping + redacted Debug
    let fetched_user: UserRow = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(user_a)
        .fetch_one(&mut *tx)
        .await
        .expect("UserRow maps cleanly");
    assert!(!format!("{fetched_user:?}").contains("$argon2id$"));

    // Duplicate email -> Conflict via map_sqlx_error (isolated in savepoint so tx stays active)
    let mut sp = tx.begin().await.expect("savepoint begins");
    let dup_email_err = sqlx::query(
        "INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'user')",
    )
    .bind(Uuid::new_v4())
    .bind(&user_a_email)
    .execute(&mut *sp)
    .await
    .expect_err("duplicate email must fail");
    assert!(matches!(
        map_sqlx_error(dup_email_err),
        AppError::Conflict(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    // Unnormalized uppercase email -> CHECK violation -> Validation via map_sqlx_error
    let mut sp = tx.begin().await.expect("savepoint begins");
    let bad_email_err = sqlx::query(
        "INSERT INTO users (id, email, password_hash, role) VALUES ($1, 'UPPER@TEST.LOCAL', 'h', 'user')",
    )
    .bind(Uuid::new_v4())
    .execute(&mut *sp)
    .await
    .expect_err("uppercase email must fail check");
    assert!(matches!(
        map_sqlx_error(bad_email_err),
        AppError::Validation(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    let vault_a = insert_test_vault(&mut tx, user_a).await;
    let fetched_vault: VaultRow = sqlx::query_as("SELECT * FROM vaults WHERE id = $1")
        .bind(vault_a)
        .fetch_one(&mut *tx)
        .await
        .expect("VaultRow maps cleanly");
    assert_eq!(fetched_vault.key_version, 1);

    // 1:1 vault per user constraint
    let mut sp = tx.begin().await.expect("savepoint begins");
    let second_vault_err = sqlx::query(
        "INSERT INTO vaults (
            id, user_id, kdf_algorithm, kdf_params, kdf_salt,
            encryption_algorithm, encrypted_sentinel, verification_nonce
        ) VALUES ($1, $2, 'argon2id', '{}'::jsonb, $3, 'AES-256-GCM', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_a)
    .bind(vec![0x11_u8; 16])
    .bind(vec![0x22_u8; 32])
    .bind(vec![0x33_u8; 12])
    .execute(&mut *sp)
    .await
    .expect_err("second vault per user must fail");
    assert!(matches!(
        map_sqlx_error(second_vault_err),
        AppError::Conflict(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    // Composite ownership FK: User A's vault_id paired with User B's user_id MUST fail
    let mut sp = tx.begin().await.expect("savepoint begins");
    let cross_owner_err = sqlx::query(
        "INSERT INTO vault_items (id, vault_id, user_id, ciphertext, nonce, schema_version)
         VALUES ($1, $2, $3, $4, $5, 1)",
    )
    .bind(Uuid::new_v4())
    .bind(vault_a)
    .bind(user_b)
    .bind(vec![0x44_u8; 32])
    .bind(vec![0x55_u8; 12])
    .execute(&mut *sp)
    .await
    .expect_err("mismatched (vault_id, user_id) must violate composite FK");
    assert!(matches!(
        map_sqlx_error(cross_owner_err),
        AppError::Validation(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    // Nonce length != 12 bytes must fail CHECK constraint
    let mut sp = tx.begin().await.expect("savepoint begins");
    let bad_nonce_err = sqlx::query(
        "INSERT INTO vault_items (id, vault_id, user_id, ciphertext, nonce, schema_version)
         VALUES ($1, $2, $3, $4, $5, 1)",
    )
    .bind(Uuid::new_v4())
    .bind(vault_a)
    .bind(user_a)
    .bind(vec![0x44_u8; 32])
    .bind(vec![0x55_u8; 8])
    .execute(&mut *sp)
    .await
    .expect_err("non-12-byte nonce must fail CHECK");
    assert!(matches!(
        map_sqlx_error(bad_nonce_err),
        AppError::Validation(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    // Valid vault_item + session + audit_log map cleanly into typed structs
    let item_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO vault_items (id, vault_id, user_id, ciphertext, nonce, schema_version)
         VALUES ($1, $2, $3, $4, $5, 1)",
    )
    .bind(item_id)
    .bind(vault_a)
    .bind(user_a)
    .bind(vec![0x44_u8; 48])
    .bind(vec![0x55_u8; 12])
    .execute(&mut *tx)
    .await
    .expect("valid vault_item inserts");

    let item: VaultItemRow = sqlx::query_as("SELECT * FROM vault_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&mut *tx)
        .await
        .expect("VaultItemRow maps cleanly");
    assert_eq!(item.nonce.len(), 12);

    let session_id = Uuid::new_v4();
    let token_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_id, expires_at)
         VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')",
    )
    .bind(session_id)
    .bind(user_a)
    .bind(token_id)
    .execute(&mut *tx)
    .await
    .expect("session inserts");

    let session: SessionRow = sqlx::query_as("SELECT * FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(&mut *tx)
        .await
        .expect("SessionRow maps cleanly");
    assert!(session.revoked_at.is_none());

    let audit_id = Uuid::new_v4();
    let ip: IpNet = "127.0.0.1/32".parse().expect("valid IpNet");
    sqlx::query(
        "INSERT INTO audit_logs (id, user_id, event_type, event_source, ip_address, metadata)
         VALUES ($1, $2, 'login_success', 'server_verified', $3, $4)",
    )
    .bind(audit_id)
    .bind(user_a)
    .bind(ip)
    .bind(json!({ "method": "test" }))
    .execute(&mut *tx)
    .await
    .expect("audit log inserts");

    let audit: AuditLogRow = sqlx::query_as("SELECT * FROM audit_logs WHERE id = $1")
        .bind(audit_id)
        .fetch_one(&mut *tx)
        .await
        .expect("AuditLogRow maps cleanly");
    assert_eq!(audit.ip_address, Some(ip));

    // Invalid event_source rejected
    let mut sp = tx.begin().await.expect("savepoint begins");
    let bad_source_err = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, event_type, event_source)
         VALUES ($1, $2, 'x', 'untrusted_source')",
    )
    .bind(Uuid::new_v4())
    .bind(user_a)
    .execute(&mut *sp)
    .await
    .expect_err("invalid event_source must fail check");
    assert!(matches!(
        map_sqlx_error(bad_source_err),
        AppError::Validation(_)
    ));
    sp.rollback().await.expect("savepoint rolls back");

    // Delete user_a: vault + vault_items + sessions cascade, while audit_logs preserves row with user_id = NULL
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_a)
        .execute(&mut *tx)
        .await
        .expect("user delete cascades cleanly");

    let item_count: i64 = sqlx::query_scalar("SELECT count(*) FROM vault_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&mut *tx)
        .await
        .expect("count query succeeds");
    assert_eq!(item_count, 0);

    let remaining_audit_user: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM audit_logs WHERE id = $1")
            .bind(audit_id)
            .fetch_one(&mut *tx)
            .await
            .expect("audit log remains after user deletion");
    assert_eq!(remaining_audit_user, None);

    tx.rollback()
        .await
        .expect("test transaction rolls back cleanly");
    pool.close().await;
}

#[tokio::test]
async fn transactions_commit_atomically_and_roll_back_on_failure() {
    let pool = setup_live_pool().await;

    let rollback_email = format!("phase04-rollback-{}@test.local", Uuid::new_v4());
    let mut tx_fail = begin_tx(&pool).await.expect("tx_fail begins");
    let fail_user_id = insert_test_user(&mut tx_fail, &rollback_email, "user").await;

    // Step 2 intentionally violates chk_vaults_kdf_salt_len
    let step2_err = sqlx::query(
        "INSERT INTO vaults (
            id, user_id, kdf_algorithm, kdf_params, kdf_salt,
            encryption_algorithm, encrypted_sentinel, verification_nonce
        ) VALUES ($1, $2, 'argon2id', '{}'::jsonb, $3, 'AES-256-GCM', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(fail_user_id)
    .bind(vec![0x01_u8; 4])
    .bind(vec![0x02_u8; 32])
    .bind(vec![0x03_u8; 12])
    .execute(&mut *tx_fail)
    .await;
    assert!(step2_err.is_err());

    tx_fail
        .rollback()
        .await
        .expect("failed transaction rolls back");

    let persisted_after_rollback: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE id = $1")
            .bind(fail_user_id)
            .fetch_one(&pool)
            .await
            .expect("count query succeeds");
    assert_eq!(
        persisted_after_rollback, 0,
        "rolled-back user write must not persist"
    );

    // Commit path + immediate scoped cleanup
    let commit_email = format!("phase04-commit-{}@test.local", Uuid::new_v4());
    let mut tx_ok = begin_tx(&pool).await.expect("tx_ok begins");
    let ok_user_id = insert_test_user(&mut tx_ok, &commit_email, "user").await;
    let ok_vault_id = insert_test_vault(&mut tx_ok, ok_user_id).await;
    tx_ok.commit().await.expect("valid transaction commits");

    let persisted_vault_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM vaults WHERE id = $1 AND user_id = $2")
            .bind(ok_vault_id)
            .bind(ok_user_id)
            .fetch_one(&pool)
            .await
            .expect("count query succeeds");
    assert_eq!(persisted_vault_count, 1);

    // Clean up committed test fixture
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(ok_user_id)
        .execute(&pool)
        .await
        .expect("cleanup deletes test user");

    pool.close().await;
}
