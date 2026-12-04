import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { run } from '@adversary-memory/cli';

const root = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const tmp = mkdtempSync(join(tmpdir(), 'adversary-memory-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

async function cli(args: string[], cwd = root, env: Record<string, string> = {}): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  const code = await run(args, {
    stdout: (t) => {
      out += t;
    },
    stderr: (t) => {
      err += t;
    },
    env: { ...env, PATH: process.env['PATH'] ?? '', SystemRoot: process.env['SystemRoot'] ?? '' },
    cwd,
    isTTY: false,
    columns: 100,
  });
  return { code, out, err };
}

describe('cli', () => {
  it('prints the version and the help', async () => {
    assert.equal((await cli(['--version'])).out.trim(), '0.1.0');
    const help = await cli([]);
    assert.equal(help.code, 0);
    assert.match(help.out, /reuse <lab> <experiment\|claim>/);
  });

  it('analyzes a folder lab and a single-file lab', async () => {
    const a = await cli(['analyze', 'examples/checkout']);
    assert.equal(a.code, 0);
    assert.match(a.out, /3 of 4 claims go beyond what is demonstrated today/);
    const es = await cli(['analyze', 'examples/edr-laboratorio.yaml', '--lang', 'es']);
    assert.match(es.out, /CONCLUSIONES/);
    assert.equal((await cli(['analyze', 'examples/checkout', '--fail-on', 'critical'])).code, 1);
    assert.equal((await cli(['analyze', 'examples/healthy.yaml', '--fail-on', 'low'])).code, 0);
  });

  it('writes every format, and refuses to overwrite a record file', async () => {
    for (const ext of ['html', 'md', 'json', 'sarif']) {
      const out = join(tmp, `report.${ext}`);
      const r = await cli(['analyze', 'examples/checkout', '--out', out]);
      assert.equal(r.code, 0, r.err);
      assert.ok(readFileSync(out, 'utf8').length > 500);
    }
    const r = await cli(['analyze', 'examples/healthy.yaml', '--out', 'examples/healthy.yaml', '--format', 'text', '--force']);
    assert.equal(r.code, 2);
    assert.match(r.err, /Refusing to overwrite the record file/);
  });

  it('audit fails while a claim is not demonstrated', async () => {
    assert.equal((await cli(['audit', 'examples/checkout'])).code, 1);
    assert.equal((await cli(['audit', 'examples/healthy.yaml'])).code, 0);
  });

  it('reuse answers for experiments and claims', async () => {
    const no = await cli(['reuse', 'examples/checkout', 'EXP-2026-031']);
    assert.equal(no.code, 1);
    assert.match(no.out, /NOT REUSABLE/);
    assert.match(no.out, /edge-waf\.config\.ruleset: crs-3\.3 → crs-4\.0/);
    const yes = await cli(['reuse', 'examples/checkout', 'EXP-2026-058']);
    assert.equal(yes.code, 0);
    assert.match(yes.out, /REUSABLE/);
    assert.equal((await cli(['reuse', 'examples/checkout', 'EXP-2026-058', '--env', 'staging'])).code, 1);
    assert.equal((await cli(['reuse', 'examples/checkout', 'waf-sqli-http1', '--set', 'edge-waf.config.mode=detect'])).code, 1);
    const typo = await cli(['reuse', 'examples/checkout', 'EXP-2026-03']);
    assert.equal(typo.code, 2);
    assert.match(typo.err, /did you mean/);
  });

  it('impact lists what a change would invalidate', async () => {
    const r = await cli(['impact', 'examples/checkout', '--set', 'edge-waf.version=5.1.0']);
    assert.equal(r.code, 1);
    assert.match(r.out, /Re-run after the change: EXP-2026-058, EXP-2026-066/);
    const harmless = await cli(['impact', 'examples/checkout', '--set', 'edge-waf.version=5.0.1']);
    assert.equal(harmless.code, 0);
    assert.match(harmless.out, /invalidates nothing/);
    assert.equal((await cli(['impact', 'examples/checkout'])).code, 2);
  });

  it('records and runs experiments into a folder lab', async () => {
    const lab = join(tmp, 'lab');
    cpSync(join(root, 'examples/checkout'), lab, { recursive: true });
    const rec = await cli(['record', lab, '--defense', 'waf-sqli', '--result', 'held', '--condition', 'encoding=url', '--condition', 'channel=http2', '--id', 'NEW-1', '--limitation', 'JSON only']);
    assert.equal(rec.code, 0, rec.err);
    const yaml = readFileSync(join(lab, 'experiments', 'NEW-1.yaml'), 'utf8');
    assert.match(yaml, /ruleset: crs-4\.0/);
    assert.equal((await cli(['record', lab, '--defense', 'waf-sqli', '--result', 'held', '--id', 'NEW-1'])).code, 2, 'ids are unique');

    const script = join(tmp, 'probe.mjs');
    writeFileSync(script, 'console.log("blocked 50 of 50"); process.exit(1);\n');
    const ran = await cli(['run', lab, '--defense', 'waf-sqli', '--id', 'RUN-1', '--condition', 'encoding=unicode', '--condition', 'channel=http2', '--', process.execPath, script]);
    assert.equal(ran.code, 0, ran.err);
    assert.match(ran.err, /→ failed/);
    const runYaml = readFileSync(join(lab, 'experiments', 'RUN-1.yaml'), 'utf8');
    assert.match(runYaml, /result: failed/);
    assert.match(runYaml, /sha256: [a-f0-9]{64}/);
    assert.ok(existsSync(join(lab, 'evidence', 'RUN-1.log')));
    const after = await cli(['map', lab, '--defense', 'waf-sqli', '--as-of', '2026-12-03']);
    assert.match(after.out, /RUN-1/);
    assert.equal((await cli(['run', lab, '--defense', 'waf-sqli'])).code, 2, 'needs a command');
  });

  it('init writes a starter lab that analyzes cleanly', async () => {
    const dir = join(tmp, 'starter');
    assert.equal((await cli(['init', dir])).code, 0);
    assert.equal((await cli(['validate', dir])).code, 0);
    assert.equal((await cli(['init', dir])).code, 2, 'never overwrites without --force');
    const es = join(tmp, 'inicial');
    assert.equal((await cli(['init', es, '--lang', 'es'])).code, 0);
    const r = await cli(['analyze', es, '--lang', 'es']);
    assert.equal(r.code, 0, r.err);
    assert.match(r.out, /Mi laboratorio/);
  });

  it('reports record errors with their line and exits 2', async () => {
    const bad = join(tmp, 'bad.yaml');
    writeFileSync(bad, 'defenses:\n  - id: a\nexperiments:\n  - id: X\n    defense: b\n    date: nope\n    result: held\n');
    const r = await cli(['validate', bad]);
    assert.equal(r.code, 2);
    assert.match(r.err, /line 6: .*not a valid date/);
  });

  it('rejects unknown options and commands', async () => {
    assert.equal((await cli(['analyze', 'examples/checkout', '--bogus'])).code, 2);
    assert.equal((await cli(['dance'])).code, 2);
  });

  it('loads plugins', async () => {
    const r = await cli(['analyze', 'examples/checkout', '--plugin', './examples/plugins/audit-grade.mjs', '--format', 'json']);
    assert.equal(r.code, 0, r.err);
    const report = JSON.parse(r.out);
    assert.ok(report.findings.some((f: { detector: string }) => f.detector === 'audit-grade-evidence'));
  });

  it('explains detectors and validity', async () => {
    assert.match((await cli(['explain'])).out, /32 detectors/);
    assert.match((await cli(['explain', 'validity', '--lang', 'es'])).out, /Confianza = estado/);
    assert.equal((await cli(['explain', 'nope'])).code, 2);
  });
});
