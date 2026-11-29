import { AlertTriangle, Cpu, Database, Lock, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';

import { APP_ROUTES } from '@/app/router/route-config';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';

const CONTROLS = [
  {
    icon: Cpu,
    title: 'Web Worker Argon2id Key Derivation',
    detail:
      'Key derivation runs inside an isolated Web Worker using hash-wasm (64 MiB memory, 3 iterations, parallelism 1). Derived key material imports into a non-extractable Web Crypto handle and transient buffers are cleared.',
  },
  {
    icon: Lock,
    title: 'AES-256-GCM & Canonical AAD Binding',
    detail:
      'Every Credential JSON payload (schema_version = 1) uses a unique 96-bit CSPRNG nonce and Additional Authenticated Data bound to vault_id, client UUIDv4 item_id, and schema_version to block cross-item or cross-vault transplantation.',
  },
  {
    icon: Database,
    title: 'Revocable Sessions & Double-Submit CSRF',
    detail:
      'Sessions use HttpOnly SameSite=Lax JWT cookies backed by PostgreSQL session rows. Every state-changing request requires a matching Origin header and HMAC-SHA256 X-CSRF-Token validated in constant time.',
  },
];

const DOCUMENTED_LIMITATIONS = [
  'Client-side encryption cannot defend against active XSS or malicious browser extensions executing while the Vault is unlocked.',
  'JavaScript and V8 garbage collection cannot guarantee deterministic physical memory wiping of decrypted strings after locking.',
  'No Account Password or Master Password recovery exists in v1; forgotten Master Passwords permanently forfeit Vault decryption.',
  'Local backend rate limiting uses single-instance in-memory state.',
];

/** Public security design, trust boundaries, and known limitations overview (`/security`). */
export function SecurityArchitecturePage() {
  useDocumentTitle('Security Architecture');

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <Badge variant="info">
          <ShieldCheck className="size-3" aria-hidden="true" />
          Transparent Threat &amp; Trust Model
        </Badge>
        <h1 className="text-3xl font-semibold tracking-tight text-foreground">
          Security Architecture &amp; Documented Boundaries
        </h1>
        <p className="max-w-2xl text-sm leading-relaxed text-muted-foreground sm:text-base">
          SecureVault is engineered around minimal server trust: the backend enforces
          authentication, role isolation, and integrity checks without ever learning your Master
          Password or Credentials.
        </p>
      </section>

      <div className="grid gap-5 md:grid-cols-3">
        {CONTROLS.map((item) => {
          const Icon = item.icon;
          return (
            <Card key={item.title}>
              <CardHeader>
                <div className="mb-1 flex size-9 items-center justify-center rounded-lg border border-border bg-surface text-primary">
                  <Icon className="size-4" aria-hidden="true" />
                </div>
                <CardTitle>{item.title}</CardTitle>
              </CardHeader>
              <CardContent className="pt-0">
                <CardDescription>{item.detail}</CardDescription>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <AlertTriangle className="size-4 text-amber-300" aria-hidden="true" />
            <CardTitle>Documented Security Limitations (v1)</CardTitle>
          </div>
          <CardDescription>
            Explicitly acknowledged boundaries kept transparent rather than overstated.
          </CardDescription>
        </CardHeader>
        <CardContent className="pt-0">
          <ul className="list-disc space-y-2 pl-5 text-sm leading-relaxed text-muted-foreground">
            {DOCUMENTED_LIMITATIONS.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
          <div className="mt-6 flex flex-wrap gap-3">
            <Button asChild size="sm">
              <Link to={APP_ROUTES.register}>Create Account</Link>
            </Button>
            <Button asChild variant="outline" size="sm">
              <Link to={APP_ROUTES.home}>Return Overview</Link>
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export default SecurityArchitecturePage;
