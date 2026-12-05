// Structure checks: each SKILL.md follows the Agent Skills format, the plugin and marketplace
// manifests agree, and the zips hold exactly the skill folders.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { root, skillsDir } from './helpers.mjs';

const SKILLS = { 'emv-tools': 'emv.mjs', 'sim-tools': 'sim.mjs', 'telecom-tools': 'telecom.mjs' };

/** Minimal frontmatter reader: top-level "key: value" lines and one nested map (metadata). */
function frontmatter(md) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(md);
  assert.ok(m, 'SKILL.md starts with YAML frontmatter');
  const out = {};
  let nested = null;
  for (const line of m[1].split(/\r?\n/)) {
    if (!line.trim()) continue;
    const kv = /^(\s*)([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    assert.ok(kv, `frontmatter line parses: ${line}`);
    const [, indent, key, raw] = kv;
    const value = raw.replace(/^"(.*)"$/, '$1').replace(/^'(.*)'$/, '$1');
    if (indent) {
      assert.ok(nested, `nested key ${key} under a map`);
      out[nested][key] = value;
    } else if (raw === '') {
      nested = key;
      out[key] = {};
    } else {
      nested = null;
      out[key] = value;
    }
  }
  return { data: out, body: md.slice(m[0].length) };
}

for (const [skill, script] of Object.entries(SKILLS)) {
  const dir = join(skillsDir, skill);
  const mdPath = join(dir, 'SKILL.md');
  test(`${skill}: SKILL.md follows the Agent Skills format`, { skip: !existsSync(mdPath) }, () => {
    const md = readFileSync(mdPath, 'utf8');
    const { data, body } = frontmatter(md);
    assert.equal(data.name, skill, 'name matches the folder');
    assert.match(data.name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
    assert.ok(data.name.length <= 64);
    assert.ok(data.description && data.description.length <= 1024, `description length ${data.description?.length}`);
    assert.equal(data.license, 'MIT');
    if (data.compatibility) assert.ok(data.compatibility.length <= 500);
    for (const v of Object.values(data.metadata ?? {})) assert.equal(typeof v, 'string');
    assert.ok(md.split('\n').length < 500, 'SKILL.md under 500 lines');
    assert.ok(body.includes('Use test keys and test data only.'), 'test-keys notice');
    assert.ok(body.includes('https://api.idnteq.net/mcp'), 'points to the hosted MCP server');
    assert.ok(body.includes(`scripts/${script}`), `names scripts/${script}`);
    assert.ok(existsSync(join(dir, 'scripts', script)), `scripts/${script} is built`);
    assert.ok(existsSync(join(dir, 'LICENSE.txt')), 'LICENSE.txt');
    for (const [, link] of body.matchAll(/\]\((references\/[^)#]+)\)/g)) assert.ok(existsSync(join(dir, link)), `link ${link} exists`);
    assert.doesNotMatch(md, /narrowbandseo|intelcav/i);
  });
}

test('plugin and marketplace manifests agree', () => {
  const market = JSON.parse(readFileSync(join(root, '.claude-plugin', 'marketplace.json'), 'utf8'));
  assert.equal(market.plugins.length, 1);
  const entry = market.plugins[0];
  const pluginRoot = join(root, entry.source);
  const plugin = JSON.parse(readFileSync(join(pluginRoot, '.claude-plugin', 'plugin.json'), 'utf8'));
  assert.equal(entry.name, plugin.name);
  assert.doesNotMatch(plugin.name, /claude|anthropic/);
  const mcp = JSON.parse(readFileSync(join(pluginRoot, '.mcp.json'), 'utf8'));
  assert.deepEqual(mcp.mcpServers.idnteq, { type: 'http', url: 'https://api.idnteq.net/mcp' });
  assert.deepEqual(readdirSync(join(pluginRoot, 'skills')).sort(), Object.keys(SKILLS));
});

/** Reads a zip's central directory and inflates every entry. */
function readZip(buf) {
  const eocd = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const files = {};
  for (let i = 0; i < count; i++) {
    assert.equal(buf.readUInt32LE(p), 0x02014b50);
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const nlen = buf.readUInt16LE(p + 28);
    const xlen = buf.readUInt16LE(p + 30);
    const clen = buf.readUInt16LE(p + 32);
    const off = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    const lnlen = buf.readUInt16LE(off + 26);
    const lxlen = buf.readUInt16LE(off + 28);
    const data = buf.subarray(off + 30 + lnlen + lxlen, off + 30 + lnlen + lxlen + csize);
    files[name] = method === 8 ? inflateRawSync(data) : data;
    p += 46 + nlen + xlen + clen;
  }
  return files;
}

function walk(dir) {
  return readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));
}

test('zips hold each skill folder byte for byte', () => {
  const out = mkdtempSync(join(tmpdir(), 'skills-zip-'));
  try {
    execFileSync(process.execPath, [join(root, 'build', 'zip.mjs'), '--out', out], { encoding: 'utf8' });
    for (const skill of Object.keys(SKILLS)) {
      const dir = join(skillsDir, skill);
      if (!existsSync(join(dir, 'SKILL.md'))) continue;
      const files = readZip(readFileSync(join(out, `${skill}.zip`)));
      const expected = walk(dir).map((p) => `${skill}/${relative(dir, p).split('\\').join('/')}`).sort();
      assert.deepEqual(Object.keys(files).sort(), expected);
      for (const name of expected) {
        assert.ok(files[name].equals(readFileSync(join(dir, name.slice(skill.length + 1)))), `${name} matches`);
      }
    }
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});
