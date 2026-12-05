// Every script runs without network access: the bundles reference no network module or API,
// and each script's help and every command's help run with the network blocked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { SCRIPTS, run } from './helpers.mjs';

const NETWORK_PATTERNS = [
  /\bfetch\s*\(/,
  /from\s+["'](node:)?(http|https|net|tls|dgram|dns|http2)["']/,
  /require\(["'](node:)?(http|https|net|tls|dgram|dns|http2)["']\)/,
  /\bXMLHttpRequest\b/,
  /\bnew\s+WebSocket\b/,
  /\bEventSource\b/,
];

for (const [id, script] of Object.entries(SCRIPTS)) {
  test(`${id}: bundle has no network code and no imports beyond node builtins`, { skip: !existsSync(script) }, () => {
    const src = readFileSync(script, 'utf8');
    for (const re of NETWORK_PATTERNS) assert.doesNotMatch(src, re, `${id} bundle matches ${re}`);
    const imports = [...src.matchAll(/^\s*import\s[^'"]*["']([^'"]+)["']/gm)].map((m) => m[1]);
    for (const spec of imports) assert.match(spec, /^node:/, `${id} imports "${spec}" (only node: builtins allowed)`);
    assert.doesNotMatch(src, /\brequire\(["'](?!node:)/, `${id} requires a non-builtin module`);
  });

  test(`${id}: --help and every command's --help run offline`, { skip: !existsSync(script) }, () => {
    const main = run(script, ['--help']);
    assert.equal(main.code, 0, main.stderr);
    assert.match(main.stdout, /Commands:/);
    const commands = [...main.stdout.split('Commands:')[1].matchAll(/^  (\S+)\s{2,}/gm)].map((m) => m[1]);
    assert.ok(commands.length > 0, 'no commands listed');
    for (const c of commands) {
      const h = run(script, [c, '--help']);
      assert.equal(h.code, 0, `${c} --help: ${h.stderr}`);
      assert.match(h.stdout, /^Usage: /, `${c} --help`);
    }
  });

  test(`${id}: unknown command exits 2 with a message on stderr`, { skip: !existsSync(script) }, () => {
    const r = run(script, ['no-such-command']);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /^error: unknown command/);
    assert.equal(r.stdout, '');
  });
}
