import { useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

import { useVaultSession } from '@/app/providers';
import { APP_ROUTES } from '@/app/router/route-config';
import { notify } from '@/components/feedback';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { CredentialForm } from '@/features/vault/components/CredentialForm';
import { VaultAccessGate } from '@/features/vault/components/VaultAccessGate';
import { useDocumentTitle } from '@/hooks';
import type { CredentialPayloadV1 } from '@/lib/crypto';
import { formatVaultOperationError } from '@/lib/vault';

interface CreateLocationState {
  readonly generatedPassword?: string | undefined;
}

/** Create and encrypt a new Credential locally (`POST /api/v1/vault/items`). */
export function VaultCreatePage() {
  useDocumentTitle('New Credential');
  const location = useLocation();
  const navigate = useNavigate();
  const { createItem, isBusy } = useVaultSession();

  const initialPassword = (location.state as CreateLocationState | null)?.generatedPassword;
  const [submitError, setSubmitError] = useState<string | null>(null);

  const handleSubmit = async (credential: CredentialPayloadV1): Promise<void> => {
    setSubmitError(null);
    try {
      const created = await createItem(credential);
      notify.success('Credential encrypted and saved', {
        description: `${created.credential.serviceName} persisted securely as ciphertext.`,
      });
      void navigate(`/app/vault/${created.id}`, { replace: true });
    } catch (err) {
      setSubmitError(formatVaultOperationError(err));
    }
  };

  return (
    <VaultAccessGate>
      <Card className="mx-auto max-w-2xl">
        <CardHeader>
          <CardTitle>Create Encrypted Credential</CardTitle>
          <CardDescription>
            Generates a client UUIDv4 item ID, canonical AAD, and fresh 96-bit AES-GCM nonce locally
            in your browser.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <CredentialForm
            mode="create"
            initialCredential={initialPassword ? { password: initialPassword } : undefined}
            submitLabel="Encrypt & Save Credential"
            isBusy={isBusy}
            submitError={submitError}
            onSubmit={handleSubmit}
            onCancel={() => void navigate(APP_ROUTES.appVault)}
          />
        </CardContent>
      </Card>
    </VaultAccessGate>
  );
}

export default VaultCreatePage;
