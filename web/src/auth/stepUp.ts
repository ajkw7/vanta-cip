import { ApiError, subscribeToSession } from '../api/client';

// The server refuses some actions unless the user signed in with a passkey a few
// minutes ago. `App` shows a dialog while a request to do that is pending.
interface StepUpRequest {
  promise: Promise<void>;
  resolve: () => void;
  reject: (reason: Error) => void;
}

let pending: StepUpRequest | null = null;
const listeners = new Set<() => void>();

function setPending(request: StepUpRequest | null): void {
  pending = request;
  listeners.forEach((listener) => listener());
}

export function isStepUpPending(): boolean {
  return pending !== null;
}

/** Calls `listener` when a request starts and when it ends. */
export function subscribeToStepUp(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function requestStepUp(): Promise<void> {
  if (pending) return pending.promise;
  let resolve = () => {};
  let reject: StepUpRequest['reject'] = () => {};
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  setPending({ promise, resolve, reject });
  return promise;
}

export function confirmStepUp(): void {
  const request = pending;
  if (!request) return;
  setPending(null);
  request.resolve();
}

export function cancelStepUp(
  reason = 'Not confirmed with a passkey, so nothing was changed.',
): void {
  const request = pending;
  if (!request) return;
  setPending(null);
  request.reject(new Error(reason));
}

// The action was meant for the account that was signed in when it started.
subscribeToSession(() =>
  cancelStepUp('The signed-in account changed, so nothing else was done.'),
);

function isStepUpRequired(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 403 &&
    (err.body as { code?: unknown } | null)?.code === 'step_up_required'
  );
}

/** Runs `action`, and once more after a passkey sign-in if the server asks for one. */
export async function withStepUp<T>(action: () => Promise<T>): Promise<T> {
  try {
    return await action();
  } catch (err) {
    if (!isStepUpRequired(err)) throw err;
  }
  await requestStepUp();
  return action();
}
