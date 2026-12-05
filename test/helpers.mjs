// Runs a built skill script the way an agent would, with network access blocked.
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const skillsDir = join(root, 'plugins', 'idnteq-tools', 'skills');
const noNetwork = join(root, 'test', 'no-network.cjs');

export const SCRIPTS = {
  emv: join(skillsDir, 'emv-tools', 'scripts', 'emv.mjs'),
  sim: join(skillsDir, 'sim-tools', 'scripts', 'sim.mjs'),
  telecom: join(skillsDir, 'telecom-tools', 'scripts', 'telecom.mjs'),
};

/** Runs `node -r no-network.cjs <script> ...args`; returns { code, stdout, stderr, json }. */
export function run(script, args, { input, cwd } = {}) {
  const r = spawnSync(process.execPath, ['-r', noNetwork, script, ...args], {
    input: input ?? '',
    cwd: cwd ?? root,
    encoding: 'utf8',
    timeout: 60_000,
  });
  let json;
  if (r.status === 0) {
    try {
      json = JSON.parse(r.stdout);
    } catch {
      /* help text, not JSON */
    }
  }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json };
}

/** Runs and asserts exit 0 and JSON output; returns the parsed JSON. */
export function ok(script, args, opts) {
  const r = run(script, args, opts);
  if (r.code !== 0 || r.json === undefined) {
    throw new Error(`expected success from ${args.join(' ')}\nexit ${r.code}\nstderr: ${r.stderr}\nstdout: ${r.stdout.slice(0, 500)}`);
  }
  return r.json;
}

/** Runs and asserts a non-zero exit with a message on stderr and nothing on stdout; returns stderr. */
export function fails(script, args, opts) {
  const r = run(script, args, opts);
  if (r.code === 0) throw new Error(`expected failure from ${args.join(' ')}, got exit 0: ${r.stdout.slice(0, 300)}`);
  if (!r.stderr.startsWith('error: ')) throw new Error(`expected "error: ..." on stderr, got: ${r.stderr}`);
  if (r.stdout !== '') throw new Error(`expected empty stdout on failure, got: ${r.stdout.slice(0, 300)}`);
  return r.stderr;
}
