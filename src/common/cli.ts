/**
 * The shared command-line shell of the skill scripts: argument parsing, input files and stdin,
 * JSON output, help text and exit codes.
 *
 *   node scripts/<tool>.mjs <command> [positional...] [--option value] [--flag]
 *
 * Positional values and option values can be written as:
 *   -        read the value from stdin
 *   @path    read the value from a text file
 * Results go to stdout as JSON. Errors go to stderr ("error: ...") with exit code 1;
 * usage errors exit with code 2.
 */
import { readFileSync } from 'node:fs';

export interface OptionSpec {
  /** One line for the help text. */
  desc: string;
  /** "flag" takes no value. Default "string". */
  type?: 'string' | 'flag';
  /** Allowed values (checked). */
  choices?: readonly string[];
  /** Shown in help; the command applies its own default. */
  default?: string;
}

export interface Command {
  name: string;
  /** One line for the command list. */
  summary: string;
  /** Positional arguments, e.g. "<hex>" or "<command-hex> [<response-hex>]". */
  args?: string;
  options?: Record<string, OptionSpec>;
  /** Longer help: input formats, what the output holds. */
  details?: string;
  /** Example invocations (without "node scripts/x.mjs"). */
  examples?: string[];
  run(a: Args): unknown | Promise<unknown>;
}

export interface Tool {
  /** Script name, e.g. "emv.mjs". */
  script: string;
  title: string;
  /** Lines shown under the title in the main help. */
  about: string[];
  commands: Command[];
}

export class UsageError extends Error {}

/** Parsed arguments of one command, with helpers that resolve "-" and "@file". */
export class Args {
  constructor(
    readonly command: Command,
    readonly positional: string[],
    readonly options: Record<string, string | true>,
  ) {}

  /** Positional argument `i`, resolved; throws a usage error naming `what` when missing. */
  pos(i: number, what: string): string {
    const v = this.positional[i];
    if (v === undefined || v === '') throw new UsageError(`missing ${what}`);
    return resolveValue(v);
  }

  /** Optional positional argument `i`, resolved. */
  optPos(i: number): string | undefined {
    const v = this.positional[i];
    return v === undefined ? undefined : resolveValue(v);
  }

  /** All positional arguments from `i` on, resolved. */
  rest(i = 0): string[] {
    return this.positional.slice(i).map(resolveValue);
  }

  /** Option value (resolved), or `def`. */
  str(name: string, def?: string): string | undefined {
    const v = this.options[name];
    if (v === undefined) return def;
    if (v === true) throw new UsageError(`--${name} needs a value`);
    return resolveValue(v);
  }

  /** Required option value. */
  need(name: string): string {
    const v = this.str(name);
    if (v === undefined || v === '') throw new UsageError(`missing --${name}`);
    return v;
  }

  /** Integer option value, or `def`. */
  int(name: string, def?: number): number | undefined {
    const v = this.str(name);
    if (v === undefined) return def;
    if (!/^-?\d+$/.test(v.trim())) throw new UsageError(`--${name} must be an integer, got "${v}"`);
    return Number(v.trim());
  }

  flag(name: string): boolean {
    return this.options[name] === true;
  }

  /** Raw bytes of a file named by an option or positional value (for binary input). */
  static readBinary(path: string): Uint8Array {
    try {
      return new Uint8Array(readFileSync(path));
    } catch (e) {
      throw new Error(`cannot read ${path}: ${(e as Error).message}`);
    }
  }
}

let stdinCache: string | undefined;
function readStdin(): string {
  if (stdinCache === undefined) {
    try {
      stdinCache = readFileSync(0, 'utf8');
    } catch {
      stdinCache = '';
    }
  }
  return stdinCache;
}

function resolveValue(v: string): string {
  if (v === '-') return readStdin();
  if (v.startsWith('@') && v.length > 1) {
    try {
      return readFileSync(v.slice(1), 'utf8');
    } catch (e) {
      throw new Error(`cannot read ${v.slice(1)}: ${(e as Error).message}`);
    }
  }
  return v;
}

function parse(cmd: Command, argv: string[]): Args {
  const positional: string[] = [];
  const options: Record<string, string | true> = {};
  const specs = cmd.options ?? {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('--') && a.length > 2) {
      let name = a.slice(2);
      let value: string | undefined;
      const eq = name.indexOf('=');
      if (eq >= 0) {
        value = name.slice(eq + 1);
        name = name.slice(0, eq);
      }
      const spec = specs[name];
      if (!spec) throw new UsageError(`unknown option --${name} for "${cmd.name}"`);
      if (spec.type === 'flag') {
        if (value !== undefined) throw new UsageError(`--${name} takes no value`);
        options[name] = true;
        continue;
      }
      if (value === undefined) {
        value = argv[++i];
        if (value === undefined) throw new UsageError(`--${name} needs a value`);
      }
      if (spec.choices && !spec.choices.includes(value)) {
        throw new UsageError(`--${name} must be one of: ${spec.choices.join(', ')}`);
      }
      options[name] = value;
      continue;
    }
    positional.push(a);
  }
  return new Args(cmd, positional, options);
}

/** JSON with Uint8Array as hex, bigint as a decimal string, Map/Set as plain values. */
export function toJson(value: unknown): string {
  return JSON.stringify(
    value,
    (_k, v) => {
      if (v instanceof Uint8Array) return Array.from(v, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      if (typeof v === 'bigint') return v.toString();
      if (v instanceof Map) return Object.fromEntries(v);
      if (v instanceof Set) return [...v];
      if (v instanceof Error) return { error: v.message };
      return v;
    },
    2,
  );
}

function commandHelp(tool: Tool, c: Command): string {
  const lines = [`Usage: node scripts/${tool.script} ${c.name}${c.args ? ' ' + c.args : ''}${c.options ? ' [options]' : ''}`, '', c.summary];
  if (c.details) lines.push('', ...c.details.trim().split('\n'));
  const opts = Object.entries(c.options ?? {});
  if (opts.length) {
    lines.push('', 'Options:');
    const w = Math.max(...opts.map(([n, s]) => n.length + (s.type === 'flag' ? 0 : 8)));
    for (const [n, s] of opts) {
      const left = s.type === 'flag' ? `--${n}` : `--${n} <value>`;
      let d = s.desc;
      if (s.choices) d += ` (${s.choices.join(' | ')})`;
      if (s.default !== undefined) d += ` [default: ${s.default}]`;
      lines.push(`  ${left.padEnd(w + 4)}${d}`);
    }
  }
  if (c.examples?.length) {
    lines.push('', 'Examples:');
    for (const e of c.examples) lines.push(`  node scripts/${tool.script} ${e}`);
  }
  lines.push('', 'Any value can be "-" (read stdin) or "@file" (read a text file). Output: JSON on stdout.');
  return lines.join('\n');
}

function mainHelp(tool: Tool): string {
  const w = Math.max(...tool.commands.map((c) => c.name.length));
  return [
    tool.title,
    ...tool.about,
    '',
    `Usage: node scripts/${tool.script} <command> [arguments] [options]`,
    `       node scripts/${tool.script} <command> --help`,
    '',
    'Commands:',
    ...tool.commands.map((c) => `  ${c.name.padEnd(w + 2)}${c.summary}`),
    '',
    'Any value can be "-" (read stdin) or "@file" (read a text file).',
    'Output is JSON on stdout. Errors go to stderr with a non-zero exit code',
    '(1 = input or processing error, 2 = usage error).',
  ].join('\n');
}

export async function runCli(tool: Tool, argv = process.argv.slice(2)): Promise<void> {
  const [name, ...rest] = argv;
  if (!name || name === '--help' || name === '-h' || name === 'help') {
    const target = name === 'help' && rest[0] ? tool.commands.find((c) => c.name === rest[0]) : undefined;
    process.stdout.write((target ? commandHelp(tool, target) : mainHelp(tool)) + '\n');
    return;
  }
  const cmd = tool.commands.find((c) => c.name === name);
  if (!cmd) {
    process.stderr.write(`error: unknown command "${name}". Run "node scripts/${tool.script} --help" for the list.\n`);
    process.exitCode = 2;
    return;
  }
  if (rest.includes('--help') || rest.includes('-h')) {
    process.stdout.write(commandHelp(tool, cmd) + '\n');
    return;
  }
  try {
    const result = await cmd.run(parse(cmd, rest));
    process.stdout.write(toJson(result) + '\n');
  } catch (e) {
    const usage = e instanceof UsageError;
    const msg = e instanceof Error ? e.message : String(e);
    process.stderr.write(`error: ${msg}\n`);
    if (usage) process.stderr.write(`Run "node scripts/${tool.script} ${cmd.name} --help" for usage.\n`);
    process.exitCode = usage ? 2 : 1;
  }
}
