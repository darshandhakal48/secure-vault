import { Component, type ReactNode } from 'react';

import { Button } from '@/components/ui/button';

import { ErrorState } from './error-state';

export interface ErrorBoundaryProps {
  readonly children: ReactNode;
  readonly fallbackTitle?: string | undefined;
}

interface ErrorBoundaryState {
  readonly hasError: boolean;
}

/** Root-level React error boundary preventing crashes from exposing internal stack details or secrets. */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public override state: ErrorBoundaryState = { hasError: false };

  public static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  private handleReset = (): void => {
    this.setState({ hasError: false });
  };

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-background p-4">
          <ErrorState
            kind="page"
            title={this.props.fallbackTitle ?? 'Application view interrupted'}
            message="An unexpected rendering error occurred. Your session remains protected and no secret data was persisted."
            onRetry={this.handleReset}
            retryLabel="Reload view"
            action={
              <Button variant="secondary" size="sm" onClick={() => window.location.assign('/')}>
                Return home
              </Button>
            }
          />
        </div>
      );
    }

    return this.props.children;
  }
}
