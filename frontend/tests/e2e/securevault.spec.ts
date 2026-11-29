import { expect, test, type Page, type Request } from '@playwright/test';

const RUN_ID = process.env['E2E_RUN_ID'] ?? `${Date.now()}`;
const ADMIN_EMAIL = process.env['ADMIN_SEED_EMAIL'] ?? '';
const ADMIN_PASSWORD = process.env['ADMIN_SEED_PASSWORD'] ?? '';

interface RecordedApiRequest {
  readonly method: string;
  readonly url: string;
  readonly postData: string | null;
}

function attachNetworkRecorder(page: Page): RecordedApiRequest[] {
  const captured: RecordedApiRequest[] = [];
  page.on('request', (request: Request) => {
    const url = request.url();
    if (url.includes('/api/v1/')) {
      captured.push({
        method: request.method(),
        url,
        postData: request.postData(),
      });
    }
  });
  return captured;
}

function textbox(page: Page, name: string) {
  return page.getByRole('textbox', { name, exact: true });
}

function sidebarLink(page: Page, name: string) {
  return page.locator('[data-slot="desktop-sidebar"]').getByRole('link', { name, exact: true });
}

async function readCsrfCookie(page: Page): Promise<string> {
  const cookies = await page.context().cookies();
  const csrf = cookies.find((c) => c.name === 'sv_csrf');
  return csrf?.value ?? '';
}

async function registerUserViaUi(page: Page, email: string, password: string): Promise<void> {
  await page.goto('/register');
  await expect(page.getByRole('heading', { name: 'Create SecureVault Account' })).toBeVisible();
  await expect(page.getByLabel(/Full name/i)).toHaveCount(0);

  await textbox(page, 'Account Email').fill(email);
  await textbox(page, 'Account Password').fill(password);
  await textbox(page, 'Confirm Account Password').fill(password);
  await page.getByRole('button', { name: 'Create Account' }).click();

  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole('status').getByText('Account created')).toBeVisible();
}

async function loginViaUi(page: Page, email: string, password: string): Promise<void> {
  await page.goto('/login');
  await textbox(page, 'Account Email').fill(email);
  await textbox(page, 'Account Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

async function initializeVaultViaUi(page: Page, masterPassword: string): Promise<void> {
  await expect(
    page.getByRole('heading', { name: 'Initialize Your Zero-Knowledge Vault' }),
  ).toBeVisible();
  await textbox(page, 'Master Password').fill(masterPassword);
  await textbox(page, 'Confirm Master Password').fill(masterPassword);
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Initialize & Unlock Vault' }).click();
  await expect(
    page.locator('[data-slot="top-bar"]').getByText('Vault Unlocked', { exact: true }),
  ).toBeVisible({ timeout: 20_000 });
}

async function expectVaultUnlockedBadge(page: Page): Promise<void> {
  await expect(
    page.locator('[data-slot="top-bar"]').getByText('Vault Unlocked', { exact: true }),
  ).toBeVisible({ timeout: 20_000 });
}

test.describe.serial('Phase 10 — SecureVault Live Full-Stack Integration E2E', () => {
  const aliceEmail = `e2e_${RUN_ID}_alice@example.com`;
  const bobEmail = `e2e_${RUN_ID}_bob@example.com`;

  const aliceInitialAccountPass = 'AliceAccountPass#2026!';
  const aliceRotatedAccountPass = 'AliceAccountRotated#2026!';
  const aliceInitialMasterPass = 'AliceMasterSecret#2026!';
  const aliceRotatedMasterPass = 'AliceMasterRotated#2026!';

  const bobAccountPass = 'BobAccountSecret#2026!';
  const bobMasterPass = 'BobMasterSecret#2026!';

  const secretGithubPwd1 = 'GitHubInitialUltraSecret!#99';
  const secretGithubPwd2 = 'GitHubUpdatedUltraSecret!#2026';
  const secretWeakShort = 'weak123';
  const secretNotes = 'Hardware security key backup recovery note';

  let aliceItemId = '';

  test('1. Public pages, layout viewports, unauth guard, register, login & zero storage leakage', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/');
    await expect(
      page.getByRole('heading', {
        name: /Your credentials\. Encrypted\. Protected\. Under your control\./i,
      }),
    ).toBeVisible();
    const desktopOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth,
    );
    expect(desktopOverflow).toBe(false);

    await page.setViewportSize({ width: 375, height: 812 });
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth,
    );
    expect(mobileOverflow).toBe(false);
    await page.setViewportSize({ width: 1280, height: 800 });

    await page.goto('/security');
    await expect(
      page.getByRole('heading', { name: /Security Architecture & Documented Boundaries/i }),
    ).toBeVisible();

    // Unauthenticated guard on protected route redirects cleanly to /login
    await page.goto('/app');
    await expect(page).toHaveURL(/\/login/);

    await registerUserViaUi(page, aliceEmail, aliceInitialAccountPass);

    // Invalid credentials must not reveal account existence
    await loginViaUi(page, aliceEmail, 'WrongAccountPassword#123');
    await expect(
      page.getByText(/Invalid email or Account Password, or the Account is deactivated/i),
    ).toBeVisible();

    // Valid sign-in enters /app uninitialized vault state with HttpOnly cookie
    await loginViaUi(page, aliceEmail, aliceInitialAccountPass);
    await expect(page).toHaveURL(/\/app$/);
    await expect(
      page.getByRole('heading', { name: 'Initialize Your Zero-Knowledge Vault' }),
    ).toBeVisible();

    const storageAndCookieCheck = await page.evaluate(() => ({
      cookie: document.cookie,
      localLen: window.localStorage.length,
      sessionLen: window.sessionStorage.length,
    }));
    expect(storageAndCookieCheck.cookie).not.toContain('sv_session');
    expect(storageAndCookieCheck.cookie).toContain('sv_csrf=');
    expect(storageAndCookieCheck.localLen).toBe(0);
    expect(storageAndCookieCheck.sessionLen).toBe(0);
  });

  test('2. Real Argon2id/AES-256-GCM CRUD, generator, client search, reveal, security health & zero plaintext traffic', async ({
    page,
  }) => {
    const requests = attachNetworkRecorder(page);

    await loginViaUi(page, aliceEmail, aliceInitialAccountPass);
    await initializeVaultViaUi(page, aliceInitialMasterPass);

    // Password Generator -> Save to Vault without URL query parameters
    await sidebarLink(page, 'Password Generator').click();
    await expect(page).toHaveURL(/\/app\/generator$/);
    const genPwdText = await page.getByTestId('generated-password-output').textContent();
    expect((genPwdText ?? '').trim().length).toBeGreaterThanOrEqual(8);
    await page.getByRole('button', { name: 'Save to Vault' }).click();
    await expect(page).toHaveURL(/\/app\/vault\/new$/);

    // Create encrypted Credential 1 (GitHub)
    await textbox(page, 'Service Name').fill('GitHub Enterprise');
    await textbox(page, 'Website URL').fill('https://github.com/org');
    await textbox(page, 'Username or Email').fill('alice.dev@example.com');
    await textbox(page, 'Password').fill(secretGithubPwd1);
    await textbox(page, 'Tags').fill('sso, dev');
    await textbox(page, 'Private Notes').fill(secretNotes);
    await page.getByRole('button', { name: 'Encrypt & Save Credential' }).click();

    await expect(page).toHaveURL(/\/app\/vault\/[0-9a-f-]+$/);
    aliceItemId = page.url().split('/').pop() ?? '';
    expect(aliceItemId).toMatch(/^[0-9a-f-]{36}$/);

    // Verify masked initially, then reveal
    const pwdDisplay = page.getByTestId('credential-password-display');
    await expect(pwdDisplay).not.toHaveText(secretGithubPwd1);
    await page.getByRole('button', { name: 'Reveal password' }).click();
    await expect(pwdDisplay).toHaveText(secretGithubPwd1);

    // Navigate via SPA links (never reload while unlocked!) to create Credential 2 (Weak & Short)
    await sidebarLink(page, 'Vault').click();
    await page.getByRole('link', { name: 'Add Password', exact: true }).click();
    await expect(page).toHaveURL(/\/app\/vault\/new$/);
    await textbox(page, 'Service Name').fill('Legacy Forum');
    await textbox(page, 'Username or Email').fill('alice.old');
    await textbox(page, 'Password').fill(secretWeakShort);
    await page.getByRole('button', { name: 'Encrypt & Save Credential' }).click();
    await expect(page).toHaveURL(/\/app\/vault\/[0-9a-f-]+$/);

    // Local search on /app/vault makes ZERO network requests
    await sidebarLink(page, 'Vault').click();
    await expect(page.getByRole('link', { name: 'GitHub Enterprise', exact: true })).toBeVisible();
    const requestsBeforeSearch = requests.length;
    const searchInput = page.getByLabel('Search decrypted Credentials locally');
    await searchInput.fill('nomatch_query');
    await expect(page.getByText('No matching Credentials')).toBeVisible();
    await searchInput.fill('GitHub');
    await expect(page.getByRole('link', { name: 'GitHub Enterprise', exact: true })).toBeVisible();
    expect(requests.length).toBe(requestsBeforeSearch);

    // Edit Credential 1 and verify encrypted persistence across full reload + lock/unlock cycle
    await page.getByRole('link', { name: 'GitHub Enterprise', exact: true }).click();
    await page.getByRole('button', { name: 'Edit' }).click();
    await textbox(page, 'Password').fill(secretGithubPwd2);
    await page.getByRole('button', { name: 'Save & Re-Encrypt' }).click();
    await page.getByRole('button', { name: 'Reveal password' }).click();
    await expect(page.getByTestId('credential-password-display')).toHaveText(secretGithubPwd2);

    // Check Security Health flags weak & short Legacy Forum locally + confirms HIBP unsupported
    await sidebarLink(page, 'Security').click();
    await expect(page.getByText('Legacy Forum').first()).toBeVisible();
    await expect(page.getByText('External Breach Monitoring (v1): Unsupported')).toBeVisible();

    // Reload browser -> Vault must lock automatically -> wrong Master Password fails locally
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Unlock Your Vault' })).toBeVisible();
    await textbox(page, 'Master Password').fill('WrongMasterPass#999!');
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expect(
      page.getByText(/Incorrect Master Password or corrupted verification sentinel/i).first(),
    ).toBeVisible({ timeout: 20_000 });

    // Correct Master Password unlocks and retrieves updated secret via SPA navigation
    await textbox(page, 'Master Password').fill(aliceInitialMasterPass);
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expectVaultUnlockedBadge(page);

    await sidebarLink(page, 'Vault').click();
    await page.getByRole('link', { name: 'GitHub Enterprise', exact: true }).click();
    await page.getByRole('button', { name: 'Reveal password' }).click();
    await expect(page.getByTestId('credential-password-display')).toHaveText(secretGithubPwd2);

    // Assert zero Master Passwords or Credential plaintexts appeared in ANY /api/v1/ request
    for (const req of requests) {
      const body = req.postData ?? '';
      expect(body).not.toContain(aliceInitialMasterPass);
      expect(body).not.toContain('GitHub Enterprise');
      expect(body).not.toContain(secretGithubPwd1);
      expect(body).not.toContain(secretGithubPwd2);
      expect(body).not.toContain(secretWeakShort);
      expect(body).not.toContain(secretNotes);
    }
  });

  test('3. Verifies inactivity auto-lock timer wipes memory and returns to Unlock screen', async ({
    page,
  }) => {
    await page.clock.install();
    await loginViaUi(page, aliceEmail, aliceInitialAccountPass);

    await expect(page.getByRole('heading', { name: 'Unlock Your Vault' })).toBeVisible();
    await textbox(page, 'Master Password').fill(aliceInitialMasterPass);
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expectVaultUnlockedBadge(page);

    // Configure auto-lock timeout to 1 minute in /app/settings, then view decrypted Vault
    await sidebarLink(page, 'Settings').click();
    await page.getByLabel('Inactivity auto-lock timeout').click();
    await page.getByRole('option', { name: '1 minute' }).click();

    await sidebarLink(page, 'Vault').click();
    await expect(page.getByRole('link', { name: 'GitHub Enterprise', exact: true })).toBeVisible();

    // Advance virtual clock beyond 1 minute of inactivity without user interaction
    await page.clock.fastForward(65_000);

    await expect(page.getByText(/Vault locked due to inactivity/i).first()).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'GitHub Enterprise', exact: true }),
    ).not.toBeVisible();
    await expect(page.getByRole('heading', { name: 'Unlock Your Vault' })).toBeVisible();
  });

  test('4. Master Password rotation (re-encrypt), Activity History, and Account Password change', async ({
    page,
  }) => {
    await loginViaUi(page, aliceEmail, aliceInitialAccountPass);
    await textbox(page, 'Master Password').fill(aliceInitialMasterPass);
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expectVaultUnlockedBadge(page);

    // Atomic Master Password Rotation via PUT /api/v1/vault/re-encrypt
    await sidebarLink(page, 'Settings').click();
    await textbox(page, 'Current Master Password').fill(aliceInitialMasterPass);
    await textbox(page, 'New Master Password').fill(aliceRotatedMasterPass);
    await textbox(page, 'Confirm New Master Password').fill(aliceRotatedMasterPass);
    await page.getByRole('button', { name: 'Re-Encrypt Vault & Rotate Key' }).click();
    await expect(page.getByText(/Master Password rotated/i).first()).toBeVisible({
      timeout: 25_000,
    });

    // Lock on Settings and navigate to /app/vault -> Unlock prompt; verify old Master Password fails while rotated unlocks
    await page.getByRole('button', { name: 'Lock Vault' }).first().click();
    await sidebarLink(page, 'Vault').click();
    await expect(page.getByRole('heading', { name: 'Unlock Your Vault' })).toBeVisible();
    await textbox(page, 'Master Password').fill(aliceInitialMasterPass);
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expect(
      page.getByText(/Incorrect Master Password or corrupted verification sentinel/i).first(),
    ).toBeVisible({ timeout: 20_000 });

    await textbox(page, 'Master Password').fill(aliceRotatedMasterPass);
    await page.getByRole('button', { name: 'Unlock Vault' }).click();
    await expectVaultUnlockedBadge(page);

    // Verify both server_verified and client_reported events on /app/activity (ADR-0003)
    await sidebarLink(page, 'Activity History').click();
    await expect(
      page.getByText('Master Password Rotated (Vault Re-Encrypted)').first(),
    ).toBeVisible();
    expect(await page.getByText('Server Verified', { exact: true }).count()).toBeGreaterThanOrEqual(
      2,
    );
    expect(
      await page.getByText('Client Reported (Unverified)', { exact: true }).count(),
    ).toBeGreaterThanOrEqual(1);

    // Change Account Password -> revokes all active sessions -> forces re-login
    await sidebarLink(page, 'Settings').click();
    await textbox(page, 'Current Account Password').fill(aliceInitialAccountPass);
    await textbox(page, 'New Account Password').fill(aliceRotatedAccountPass);
    await textbox(page, 'Confirm New Account Password').fill(aliceRotatedAccountPass);
    await page.getByRole('button', { name: 'Update Account Password' }).click();

    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('status').getByText('Account Password updated')).toBeVisible();

    // Old Account Password rejected; new Account Password works cleanly
    await loginViaUi(page, aliceEmail, aliceInitialAccountPass);
    await expect(
      page.getByText(/Invalid email or Account Password, or the Account is deactivated/i).first(),
    ).toBeVisible();

    await loginViaUi(page, aliceEmail, aliceRotatedAccountPass);
    await expect(page).toHaveURL(/\/app$/);
  });

  test('5. Cross-user isolation (404), invalid CSRF (403), Admin boundaries & live User Deactivation', async ({
    browser,
  }) => {
    test.skip(
      !ADMIN_EMAIL || !ADMIN_PASSWORD,
      'ADMIN_SEED_EMAIL / ADMIN_SEED_PASSWORD must be supplied in environment to run Admin E2E verification',
    );

    const bobCtx = await browser.newContext();
    const bobPage = await bobCtx.newPage();

    const aliceCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();

    const adminCtx = await browser.newContext();
    const adminPage = await adminCtx.newPage();

    try {
      // Bob registers and initializes his own Vault
      await registerUserViaUi(bobPage, bobEmail, bobAccountPass);
      await loginViaUi(bobPage, bobEmail, bobAccountPass);
      await initializeVaultViaUi(bobPage, bobMasterPass);

      // Negative test (SEC-02): Bob attempts to access Alice's Vault Item UUID -> non-disclosing 404
      const crossUserStatus = await bobPage.evaluate(async (targetItemId) => {
        const res = await fetch(`/api/v1/vault/items/${targetItemId}`, {
          credentials: 'include',
        });
        return res.status;
      }, aliceItemId);
      expect(crossUserStatus).toBe(404);

      // Negative test (SEC-08): Bob sends tampered X-CSRF-Token on mutation -> 403 CSRF_INVALID
      const badCsrfResult = await bobPage.evaluate(async () => {
        const res = await fetch('/api/v1/vault/items', {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': 'tampered.invalid.csrf.token',
          },
          body: JSON.stringify({
            id: crypto.randomUUID(),
            ciphertext: btoa('12345678901234567890'),
            nonce: btoa('123456789012'),
            schema_version: 1,
          }),
        });
        const parsed = (await res.json()) as { error?: { code?: string } };
        return { status: res.status, errorCode: parsed.error?.code };
      });
      expect(badCsrfResult.status).toBe(403);
      expect(badCsrfResult.errorCode).toBe('CSRF_INVALID');

      // Alice maintains a live active session prior to Admin deactivation
      await loginViaUi(alicePage, aliceEmail, aliceRotatedAccountPass);
      await expect(alicePage).toHaveURL(/\/app$/);
      const alicePreDeactMeStatus = await alicePage.evaluate(async () => {
        const res = await fetch('/api/v1/auth/me', { credentials: 'include' });
        return res.status;
      });
      expect(alicePreDeactMeStatus).toBe(200);

      // Admin logs in -> routed strictly to /admin -> blocked from /api/v1/vault (403 ADR-0002)
      await loginViaUi(adminPage, ADMIN_EMAIL, ADMIN_PASSWORD);
      await expect(adminPage).toHaveURL(/\/admin$/);
      await expect(
        adminPage.getByText(/Zero-Knowledge Governance Boundary/i).first(),
      ).toBeVisible();

      const adminVaultProbe = await adminPage.evaluate(async () => {
        const csrfCookie = document.cookie
          .split(';')
          .map((c) => c.trim())
          .find((c) => c.startsWith('sv_csrf='))
          ?.split('=')[1];
        const res = await fetch('/api/v1/vault', {
          method: 'GET',
          credentials: 'include',
          headers: csrfCookie ? { 'X-CSRF-Token': decodeURIComponent(csrfCookie) } : {},
        });
        return res.status;
      });
      expect(adminVaultProbe).toBe(403);

      // Navigate to /admin/users -> verify self-protection & deactivate Alice
      await sidebarLink(adminPage, 'Users').click();
      await expect(adminPage).toHaveURL(/\/admin\/users$/);
      await adminPage.getByLabel('Search accounts by email').fill(aliceEmail);
      await adminPage.getByRole('button', { name: 'Apply' }).click();

      const aliceRow = adminPage.getByTestId(`admin-user-row-${aliceEmail}`);
      await expect(aliceRow).toBeVisible();
      await aliceRow.getByRole('button', { name: 'Deactivate' }).click();
      await adminPage.getByRole('button', { name: 'Confirm Deactivation' }).click();
      await expect(aliceRow.getByText('inactive', { exact: true })).toBeVisible();

      // Alice's live session is immediately revoked (401)
      const alicePostDeactMeStatus = await alicePage.evaluate(async () => {
        const res = await fetch('/api/v1/auth/me', { credentials: 'include' });
        return res.status;
      });
      expect(alicePostDeactMeStatus).toBe(401);

      // Verify Admin Security Events shows server_verified entries without client_reported events
      await sidebarLink(adminPage, 'Security Events').click();
      await expect(adminPage).toHaveURL(/\/admin\/security-events$/);
      await expect(adminPage.getByText('admin_user_status_changed').first()).toBeVisible();
      await expect(adminPage.getByText('vault_unlocked')).toHaveCount(0);

      // Confirm CSRF cookie remains valid after actions cleanly
      const adminCsrf = await readCsrfCookie(adminPage);
      expect(adminCsrf.length).toBeGreaterThan(10);
    } finally {
      await bobCtx.close();
      await aliceCtx.close();
      await adminCtx.close();
    }
  });
});
