# SecureVault

SecureVault is a zero-knowledge-oriented personal password manager where credential encryption, decryption, and security health analysis occur exclusively in the browser, while the backend handles authentication, authorization, revocable sessions, and opaque ciphertext persistence.

## Language

### Identity & Access

**User**:
An individual registered with SecureVault, identified by a unique email address and assigned either the Regular User or Administrator role.
_Avoid_: Member, customer, client

**Regular User**:
A User authorized to own at most one personal Vault and manage only their own Credentials.
_Avoid_: Standard user, normal user

**Administrator**:
A privileged User authorized to manage Account statuses and view system Security Events, strictly barred from owning a Vault or reading Credential payloads.
_Avoid_: Superuser, root, moderator

**Account**:
A User's authentication record and activation status (`active` or `inactive`), independent of whether a Vault has been initialized.
_Avoid_: Profile, vault

**Account Password**:
The authentication secret sent during login and hashed server-side; it is never used to derive Vault encryption keys.
_Avoid_: Login password, user password

**Session**:
A time-bounded, individually revocable authentication grant issued to a User upon login.
_Avoid_: Cookie, vault session, unlock

### Vault & Cryptography

**Master Password**:
The browser-only secret entered by a Regular User to derive their Vault encryption key; it is never transmitted to or recoverable by SecureVault.
_Avoid_: Account password, passphrase, vault password

**Vault**:
A Regular User's private container holding key-derivation metadata, an encrypted verification sentinel, and zero or more Vault Items.
_Avoid_: Safe, folder, keystore

**Vault Initialization**:
The post-login setup step in which a Regular User establishes their Master Password, generates a verification sentinel, and creates their Vault.
_Avoid_: Registration, signup, vault creation

**Vault State**:
The operational state of a Regular User's Vault in the browser: `uninitialized`, `locked` (no derived key in memory), or `unlocked` (derived key held in memory).
_Avoid_: Session state, auth state

**Credential**:
The decrypted, structured login data managed in browser memory (service name, website URL, username or email, password, notes, category, and tags).
_Avoid_: Vault item, entry, secret

**Vault Item**:
The opaque, server-persisted encrypted payload (`ciphertext`, `nonce`, and schema version) representing a single Credential.
_Avoid_: Credential, plaintext record, entry

### Auditing & Monitoring

**Audit Event**:
A persisted chronological record of a security-relevant or lifecycle action, explicitly classified as either `server_verified` or `client_reported`.
_Avoid_: Log line, trace

**Activity History**:
The personal Audit Event feed visible to a User, distinguishing server-verified actions from client-reported lock and unlock notices.
_Avoid_: Security log, system log

**Security Event**:
A server-verified Audit Event surfaced to Administrators for monitoring authentication failures, rate-limit triggers, and account status changes, containing zero Credential data.
_Avoid_: Activity history, alert

