# IDNTEQ agent skills

Agent Skills that let AI agents (Claude Code, Codex and other agents that read `SKILL.md` skills) run the free tools of three IDNTEQ sites on the local machine:

| Skill | Site | What it covers |
|---|---|---|
| [`emv-tools`](plugins/idnteq-tools/skills/emv-tools/SKILL.md) | [idnteq.net](https://idnteq.net/tools/) | EMV TLV and tags, APDU traces, DGI/CPS, AFL, ARQC/ARPC, CVV, PIN blocks, PVV, KCV, DES/TDES/AES, MAC, hashes, TR-31 key blocks, DUKPT, EMV certificates, RSA, ISO 8583 |
| [`sim-tools`](plugins/idnteq-tools/skills/sim-tools/SKILL.md) | [simprobe.com](https://simprobe.com/tools/) (SimProbe by IDNTEQ) | ICCID, IMSI, EID, IMEI, MSISDN, eSIM activation codes, SIM APDUs and status words, the SIM file system and EF decoders, OTA packets |
| [`telecom-tools`](plugins/idnteq-tools/skills/telecom-tools/SKILL.md) | [telcobench.com](https://telcobench.com/tools/) (TelcoBench by IDNTEQ) | SMPP PDUs, delivery receipts, SMS text coding and segments, SIP messages and call flows, SIP digest, SDP offer/answer, SMPP and SIP codes |

Each skill is a folder with a `SKILL.md` and one bundled Node.js script in `scripts/`. The scripts need Node.js 18 or later and nothing else: no dependencies, no network access. They print JSON on stdout; errors go to stderr with a non-zero exit code. `node scripts/<script>.mjs --help` lists the commands.

Use test keys and test data only.

The same tools are also available as a hosted MCP server and HTTP API at `https://api.idnteq.net/mcp` (docs: https://api.idnteq.net/). The skills run on your machine; the hosted API receives the data you send it and does not store it.

## Install

### Claude Code

As a plugin (all three skills plus the hosted MCP server):

```
/plugin marketplace add IDNTEQ/agent-skills
/plugin install idnteq-tools@idnteq
```

The same from a shell: `claude plugin marketplace add IDNTEQ/agent-skills`, then `claude plugin install idnteq-tools@idnteq`.

Skills only: copy a skill folder (or unzip its zip) into `~/.claude/skills/` for all projects, or into `.claude/skills/` in one project:

```
cp -r plugins/idnteq-tools/skills/emv-tools ~/.claude/skills/
```

Hosted MCP server only:

```
claude mcp add --transport http idnteq https://api.idnteq.net/mcp
```

### Codex

Copy a skill folder (or unzip its zip) into `~/.agents/skills/` for all repositories, or into `.agents/skills/` in one repository. Codex picks up new skills automatically; restart it if a skill does not appear.

Hosted MCP server: `codex mcp add idnteq --url https://api.idnteq.net/mcp`.

### Other agents

Put the skill folder wherever the agent loads `SKILL.md` skills from. Agents without skill support can run the scripts directly, for example:

```
node emv-tools/scripts/emv.mjs tlv-decode 6F1A840E315041592E5359532E4444463031A5088801025F2D02656E
```

### Downloads

One zip per skill, each holding a single folder:

- https://idnteq.net/agents/emv-tools.zip
- https://simprobe.com/agents/sim-tools.zip
- https://telcobench.com/agents/telecom-tools.zip

`node build/zip.mjs` builds the same zips into `dist/`.

## Layout

```
.claude-plugin/marketplace.json      the marketplace (name: idnteq)
plugins/idnteq-tools/                the plugin
  .claude-plugin/plugin.json
  .mcp.json                          hosted MCP server
  skills/<skill>/SKILL.md            instructions for the agent
  skills/<skill>/scripts/*.mjs       bundled scripts (generated, committed)
  skills/<skill>/references/*.md     short spec notes
src/                                 TypeScript sources of the scripts
vendor/                              tool logic copied from the IDNTEQ libraries and sites (see each SOURCE.md)
build/                               esbuild bundling and zip packing
test/                                vectors for every command, offline and structure checks
```

## Development

```
pnpm install
node build/build.mjs          # bundle the scripts into the skill folders
node --test                   # run every test (network access is blocked while scripts run)
node build/build.mjs --check  # fail if a committed bundle is out of date
node build/zip.mjs            # dist/<skill>.zip
```

The tests run each script as an agent would, with network access blocked, against known vectors taken from the sites' and libraries' test suites.

## Licence

MIT, see [LICENSE](LICENSE).
