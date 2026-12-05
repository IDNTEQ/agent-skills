/**
 * An Error with a stable code and the values in its message, so the tool
 * widgets can show the message in another language without reading the
 * English text. The English message is unchanged: `message` is what the
 * library always threw.
 *
 * `params.inner` (when present) is the message of a wrapped error;
 * `inner` keeps the wrapped error itself, with its own code.
 */
export type ErrorParams = Record<string, string | number>;

export class EmvError extends Error {
  readonly code: string;
  readonly params: ErrorParams;
  readonly inner?: unknown;
  constructor(code: string, message: string, params: ErrorParams = {}, inner?: unknown) {
    super(message);
    this.name = 'EmvError';
    this.code = code;
    this.params = params;
    this.inner = inner;
  }
}

/** A problem found in an input, with its code (for messages that are returned rather than thrown). */
export interface Problem { code: string; message: string; params: ErrorParams }

export const problemError = (p: Problem): EmvError => new EmvError(p.code, p.message, p.params);
