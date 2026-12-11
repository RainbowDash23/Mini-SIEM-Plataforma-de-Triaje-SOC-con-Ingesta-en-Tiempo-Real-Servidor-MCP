export interface RequestToken {
  readonly signal: AbortSignal;
  isCurrent: () => boolean;
}

/**
 * Checks whether an unknown error represents an aborted fetch or async operation.
 */
export const isAbortError = (err: unknown): boolean =>
  (err instanceof DOMException && err.name === 'AbortError') ||
  (typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError');

/**
 * Coordinates AbortController cancellation and latest-wins sequencing for async UI fetches.
 */
export class LatestRequestGuard {
  private controller: AbortController | null = null;
  private sequence = 0;

  /**
   * Aborts any in-flight request and returns a token valid only until superseded or aborted.
   */
  public next(): RequestToken {
    this.controller?.abort();
    const nextController = new AbortController();
    this.controller = nextController;
    this.sequence += 1;
    const tokenSeq = this.sequence;

    return {
      signal: nextController.signal,
      isCurrent: () => this.sequence === tokenSeq && !nextController.signal.aborted,
    };
  }

  /**
   * Aborts the active request and invalidates its token (e.g., on unmount or dependency reset).
   */
  public abort(): void {
    this.sequence += 1;
    this.controller?.abort();
    this.controller = null;
  }
}
