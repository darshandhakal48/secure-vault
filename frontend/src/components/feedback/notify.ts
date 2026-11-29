import { toast } from 'sonner';

export interface NotifyOptions {
  readonly description?: string | undefined;
  readonly id?: string | undefined;
}

function normalizeToastOptions(options?: NotifyOptions): {
  description?: string;
  id?: string;
} {
  const result: { description?: string; id?: string } = {};
  if (options?.description !== undefined) {
    result.description = options.description;
  }
  if (options?.id !== undefined) {
    result.id = options.id;
  }
  return result;
}

/** Single centralized notification facade; callers must pass only non-secret summary messages. */
export const notify = {
  success(message: string, options?: NotifyOptions): string | number {
    return toast.success(message, normalizeToastOptions(options));
  },
  error(message: string, options?: NotifyOptions): string | number {
    return toast.error(message, normalizeToastOptions(options));
  },
  warning(message: string, options?: NotifyOptions): string | number {
    return toast.warning(message, normalizeToastOptions(options));
  },
  info(message: string, options?: NotifyOptions): string | number {
    return toast.info(message, normalizeToastOptions(options));
  },
  dismiss(id?: string | number): void {
    toast.dismiss(id);
  },
};
