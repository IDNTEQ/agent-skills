/**
 * The error thrown for invalid input (for example hex with a non-hex digit or
 * an odd number of digits). Parsers that return a result object never throw
 * it; they report the same message in `error`.
 */
export class EmvError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EmvError';
  }
}
