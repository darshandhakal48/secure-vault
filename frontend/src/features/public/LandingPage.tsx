import { ArrowRight, KeyRound, Lock, ShieldCheck, ShieldOff } from 'lucide-react';
import { Link } from 'react-router-dom';

import { useAuth } from '@/app/providers';
import { APP_ROUTES, getDefaultHomeForRole } from '@/app/router/route-config';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { useDocumentTitle } from '@/hooks';

const CORE_PILLARS = [
  {
    title: 'Browser-Only Cryptography',
    badge: 'AES-256-GCM + Argon2id',
    variant: 'default' as const,
    icon: ShieldCheck,
    description:
      'Credentials are encrypted and decrypted strictly inside your browser using a non-extractable Web Crypto key derived inside an isolated Web Worker.',
  },
  {
    title: 'Dual-Password Separation',
    badge: 'Two Independent Secrets',
    variant: 'info' as const,
    icon: KeyRound,
    description:
      'Your Account Password authenticates your server Session, while your Master Password never leaves the browser or reaches PostgreSQL.',
  },
  {
    title: 'Explicit Threat Boundaries',
    badge: 'Strict Role Isolation',
    variant: 'neutral' as const,
    icon: ShieldOff,
    description:
      'Administrators govern Account status and server-verified Security Events only and are strictly barred from Vault initialization or Credential access.',
  },
];

/** Public SecureVault landing page (`/`). */
export function LandingPage() {
  const { isAuthenticated, user } = useAuth();
  useDocumentTitle('Zero-Knowledge Password Manager');

  return (
    <div className="space-y-12">
      <section aria-labelledby="hero-heading" className="space-y-6">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="default">
            <Lock className="size-3" aria-hidden="true" />
            Client-Side Zero-Knowledge
          </Badge>
          <Badge variant="outline">CYB225 Assessment 4</Badge>
        </div>

        <div className="space-y-4">
          <h1
            id="hero-heading"
            className="max-w-3xl text-3xl font-semibold tracking-tight text-foreground sm:text-5xl"
          >
            Your credentials. Encrypted. Protected. Under your control.
          </h1>
          <p className="max-w-2xl text-base leading-relaxed text-muted-foreground sm:text-lg">
            SecureVault keeps plaintext credentials, passwords, and notes strictly inside browser
            memory while storing only authenticated AES-256-GCM ciphertext blobs on the server.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {isAuthenticated && user ? (
            <Button asChild size="lg">
              <Link to={getDefaultHomeForRole(user.role)}>
                Continue to Workspace
                <ArrowRight className="size-4" aria-hidden="true" />
              </Link>
            </Button>
          ) : (
            <>
              <Button asChild size="lg">
                <Link to={APP_ROUTES.register}>
                  Create Account
                  <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
              </Button>
              <Button asChild variant="secondary" size="lg">
                <Link to={APP_ROUTES.login}>Sign in</Link>
              </Button>
            </>
          )}
          <Button asChild variant="outline" size="lg">
            <Link to={APP_ROUTES.security}>Read Security Architecture</Link>
          </Button>
        </div>
      </section>

      <section aria-labelledby="pillars-heading" className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <h2 id="pillars-heading" className="text-lg font-semibold tracking-tight text-foreground">
            Architectural Guarantees
          </h2>
        </div>

        <div className="grid gap-5 md:grid-cols-3">
          {CORE_PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <Card key={pillar.title}>
                <CardHeader>
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <div className="flex size-9 items-center justify-center rounded-lg border border-border bg-surface text-primary">
                      <Icon className="size-4" aria-hidden="true" />
                    </div>
                    <Badge variant={pillar.variant}>{pillar.badge}</Badge>
                  </div>
                  <CardTitle>{pillar.title}</CardTitle>
                </CardHeader>
                <CardContent className="pt-0">
                  <CardDescription>{pillar.description}</CardDescription>
                </CardContent>
              </Card>
            );
          })}
        </div>
      </section>
    </div>
  );
}

export default LandingPage;
