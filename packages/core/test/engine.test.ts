import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import {
  analyze,
  BUILT_IN_DETECTORS,
  buildRecord,
  impact,
  loadLab,
  loadLabText,
  parseYaml,
  reuseClaim,
  reuseExperiment,
  type AdversaryMemoryPlugin,
  type Report,
} from '@adversary-memory/core';

const ROOT = new URL('../../../examples/', import.meta.url);
const checkout = () => {
  const dir = new URL('checkout/', ROOT);
  const files = ['lab.yaml', ...readdirSync(new URL('experiments/', dir)).map((f) => `experiments/${f}`)];
  return loadLab(files.map((f) => ({ file: `examples/checkout/${f}`, text: readFileSync(new URL(f, dir), 'utf8') }))).model;
};
const single = (name: string) => loadLabText(readFileSync(new URL(name, ROOT), 'utf8'), `examples/${name}`).model;

const BASE = `
lab: { name: T, as_of: 2026-12-01, policy: { valid_for: 180d } }
current:
  waf: { version: "5.0.0", config: { ruleset: crs-4.0, paranoia: 2 } }
  net: { origin_public: false }
dimensions:
  enc: [plain, url]
  ch: [h1, h2]
defenses:
  - id: waf
    component: waf
    criticality: high
    threats: [sqli]
    dimensions: [enc, ch]
    invalidated_by: [waf.version@minor, waf.config.ruleset]
`;
const SNAP = 'snapshot: { waf: { version: "5.0.0", config: { ruleset: crs-4.0, paranoia: 2 } } }';
const exp = (id: string, date: string, extra: string, snap = SNAP) =>
  `  - id: ${id}\n    defense: waf\n    date: ${date}\n    threat: sqli\n    ${snap}\n    evidence: [{ ref: r.html, sha256: ${'a'.repeat(64)} }]\n    reproducibility: { level: scripted, script: t.sh, reruns: 2, consistent: true }\n${extra
    .split('\n')
    .map((l) => `    ${l}`)
    .join('\n')}\n`;
const lab = (experiments: string, claims = '') => `${BASE}${claims}\nexperiments:\n${experiments}`;
const run = (yaml: string, opts: Parameters<typeof analyze>[1] = {}): Report => analyze(loadLabText(yaml).model, opts);
const ids = (r: Report): string[] => r.findings.filter((f) => !f.accepted).map((f) => f.id);
const status = (r: Report, id: string) => r.experiments.find((e) => e.id === id)?.status;
const cell = (r: Report, values: string[]) => r.defenses[0]?.cells.find((c) => c.values.join() === values.join())?.state;

describe('validity', () => {
  it('keeps a result valid while nothing it recorded changes', () => {
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')));
    assert.equal(status(r, 'A'), 'valid');
    assert.ok((r.experiments[0]?.confidence ?? 0) > 0.85);
  });

  it('invalidates on a declared change, and not on an undeclared one', () => {
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')), { overrides: { 'waf.version': '5.1.0' } });
    assert.equal(status(r, 'A'), 'invalidated');
    assert.equal(r.experiments[0]?.confidence, 0);
    const patch = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')), { overrides: { 'waf.version': '5.0.3' } });
    assert.equal(status(patch, 'A'), 'valid', 'a patch release is not a minor change');
    const drift = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')), { overrides: { 'waf.config.paranoia': '1' } });
    assert.equal(status(drift, 'A'), 'drifted');
    assert.match(drift.experiments[0]?.summary ?? '', /waf\.config\.paranoia 2 → 1/);
  });

  it('invalidates when a checkable assumption becomes false', () => {
    const yaml = lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held\nassumptions: [{ text: origin is private, fact: net.origin_public, expect: false }]'));
    assert.equal(status(run(yaml), 'A'), 'valid');
    const r = run(yaml, { overrides: { 'net.origin_public': 'true' } });
    assert.equal(status(r, 'A'), 'invalidated');
    assert.ok(ids(r).includes('broken-assumption:A:net.origin_public'));
  });

  it('expires, loses context and gets superseded', () => {
    const r = run(
      lab(
        exp('OLD', '2026-01-10', 'conditions: { enc: plain, ch: h1 }\nresult: held') +
          exp('NOCTX', '2026-11-01', 'conditions: { enc: url, ch: h1 }\nresult: held', 'snapshot: {}') +
          exp('BAD', '2026-11-10', 'conditions: { enc: url, ch: h2 }\nresult: inconclusive') +
          exp('GOOD', '2026-11-11', 'conditions: { enc: url, ch: h2 }\nresult: held\nsupersedes: [BAD]'),
      ),
    );
    assert.equal(status(r, 'OLD'), 'expired');
    assert.equal(status(r, 'NOCTX'), 'context-lost');
    assert.equal(status(r, 'BAD'), 'superseded');
    assert.equal(status(r, 'GOOD'), 'valid');
    assert.equal(cell(r, ['plain', 'h1']), 'outdated-held');
    assert.equal(cell(r, ['url', 'h2']), 'held');
    assert.ok(ids(r).includes('no-snapshot:NOCTX'));
    assert.ok(ids(r).includes('expired-evidence:OLD'));
  });
});

describe('condition map', () => {
  it('only counts conditions an experiment recorded', () => {
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain }\nresult: held')));
    assert.ok(r.defenses[0]?.cells.every((c) => c.state === 'untested'));
    assert.ok(ids(r).includes('unrecorded-condition:A'));
  });

  it('expands value lists and cases', () => {
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { ch: h1 }\ncases:\n  - { enc: [plain, url], result: held }\n  - { enc: url, ch: h2, result: failed }')));
    assert.equal(cell(r, ['plain', 'h1']), 'held');
    assert.equal(cell(r, ['url', 'h1']), 'held');
    assert.equal(cell(r, ['url', 'h2']), 'failed');
    assert.equal(cell(r, ['plain', 'h2']), 'untested');
    assert.equal(r.defenses[0]?.pairwise.covered, 3);
    assert.ok(ids(r).includes('open-failure:waf:sqli'));
  });

  it('calls identical contexts with different results a contradiction, and lets the newest speak otherwise', () => {
    const same = run(lab(exp('A', '2026-11-10', 'conditions: { enc: plain, ch: h1 }\nresult: held\ninputs: { dataset: small }') + exp('B', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: failed\ninputs: { dataset: big }')));
    assert.equal(cell(same, ['plain', 'h1']), 'contradictory');
    const hidden = same.lessons.find((l) => l.kind === 'hidden-variable');
    assert.match(hidden?.detail ?? '', /input data \(.*small.*big|big.*small/);
    const other = `snapshot: { waf: { version: "5.0.0", config: { ruleset: crs-4.0, paranoia: 3 } } }`;
    const newest = run(lab(exp('A', '2026-11-10', 'conditions: { enc: plain, ch: h1 }\nresult: failed', other) + exp('B', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')));
    assert.equal(cell(newest, ['plain', 'h1']), 'held');
  });
});

describe('claims', () => {
  const claim = (scope = '', usedIn = '[Audit]') => `claims:\n  - { id: C, text: The WAF blocks SQLi, defense: waf${scope ? `, scope: ${scope}` : ''}, used_in: ${usedIn} }\n`;
  const all = 'conditions: { enc: [plain, url], ch: [h1, h2] }\nresult: held';

  it('is supported only when every claimed combination is demonstrated today', () => {
    const r = run(lab(exp('A', '2026-11-20', all), claim()));
    assert.equal(r.claims[0]?.verdict, 'supported');
    assert.equal(r.claims[0]?.support, 1);
    assert.deepEqual(r.claims[0]?.backedBy, ['A']);
  });

  it('overreaches when it speaks about conditions nobody demonstrated, and says which', () => {
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { enc: [plain, url], ch: h1 }\nresult: held'), claim()));
    const c = r.claims[0];
    assert.equal(c?.verdict, 'overreaching');
    assert.equal(c?.support, 0.5);
    assert.ok(c?.gaps.some((g) => g.text.includes('ch=h2')), JSON.stringify(c?.gaps));
    assert.ok(ids(r).includes('claim-overreach:C'));
    assert.equal(r.findings.find((f) => f.id === 'claim-overreach:C')?.severity, 'critical', 'reused in an audit');
    const narrow = run(lab(exp('A', '2026-11-20', 'conditions: { enc: [plain, url], ch: h1 }\nresult: held'), claim('{ ch: h1 }')));
    assert.equal(narrow.claims[0]?.verdict, 'supported', 'narrowing the scope to what was demonstrated');
  });

  it('goes stale when every demonstration is outdated, and is contradicted by a current failure', () => {
    const stale = run(lab(exp('A', '2026-11-20', all), claim()), { overrides: { 'waf.config.ruleset': 'crs-4.1' } });
    assert.equal(stale.claims[0]?.verdict, 'stale');
    const contra = run(lab(exp('A', '2026-11-20', all) + exp('B', '2026-11-25', 'conditions: { enc: url, ch: h2 }\nresult: failed'), claim()));
    assert.equal(contra.claims[0]?.verdict, 'contradicted');
    const none = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: inconclusive'), claim()));
    assert.equal(none.claims[0]?.verdict, 'unsupported');
  });

  it('is weak when the evidence behind it has low confidence', () => {
    const weak = `  - { id: W, defense: waf, date: 2026-11-20, threat: sqli, conditions: { enc: plain, ch: h1 }, result: held, ${SNAP.replace('snapshot:', 'snapshot:')} }\n`;
    const r = run(lab(weak, claim('{ enc: plain, ch: h1 }')));
    assert.equal(r.claims[0]?.verdict, 'weak');
  });
});

describe('learning and planning', () => {
  it('learns which fact failures concentrate on, regressions and fixes', () => {
    const p1 = `snapshot: { waf: { version: "4.1.0", config: { ruleset: crs-4.0, paranoia: 1 } } }`;
    const p2 = `snapshot: { waf: { version: "4.1.0", config: { ruleset: crs-4.0, paranoia: 2 } } }`;
    const r = run(
      lab(
        exp('A', '2026-06-01', 'conditions: { ch: h1 }\ncases: [{ enc: plain, result: failed }, { enc: url, result: failed }]', p1) +
          exp('B', '2026-07-01', 'conditions: { ch: h1 }\ncases: [{ enc: plain, result: held }, { enc: url, result: held }]', p2) +
          exp('C', '2026-08-01', 'conditions: { ch: h2 }\ncases: [{ enc: plain, result: held }]', p2) +
          exp('E', '2026-08-02', 'conditions: { ch: h2 }\ncases: [{ enc: url, result: held }]', p2) +
          exp('D', '2026-09-01', 'conditions: { ch: h1 }\ncases: [{ enc: plain, result: failed }]', `snapshot: { waf: { version: "4.2.0", config: { ruleset: crs-4.0, paranoia: 2 } } }`),
      ),
    );
    const kinds = r.lessons.map((l) => l.kind);
    assert.ok(kinds.includes('fix'), kinds.join());
    assert.ok(kinds.includes('regression'), kinds.join());
    assert.ok(r.lessons.some((l) => l.kind === 'regression' && l.title.includes('4.1.0 → 4.2.0')));
    const fact = r.lessons.find((l) => l.kind === 'fact');
    assert.ok(fact, 'a fact lesson');
    assert.ok(ids(r).some((id) => id.startsWith('learned-sensitivity:waf:waf.config.paranoia')), ids(r).join('\n'));
  });

  it('re-runs before new experiments, and covers untested pairs greedily near past failures', () => {
    const r = run(
      lab(
        exp('OLD', '2026-11-01', 'conditions: { enc: [plain, url], ch: h1 }\nresult: held', `snapshot: { waf: { version: "4.0.0", config: { ruleset: crs-4.0, paranoia: 2 } } }`) +
          exp('F', '2026-11-02', 'conditions: { enc: url, ch: h1 }\nresult: failed', `snapshot: { waf: { version: "4.0.0", config: { ruleset: crs-4.0, paranoia: 2 } } }`),
        'claims:\n  - { id: C, text: All of it, defense: waf, used_in: [Report] }\n',
      ),
    );
    assert.equal(r.next[0]?.kind, 'rerun');
    assert.equal(r.next[0]?.experiment, 'F', 'the newest experiment behind the outdated combination');
    const fresh = r.next.filter((s) => s.kind === 'new' || s.kind === 'probe');
    assert.deepEqual(fresh.map((s) => s.conditions?.['ch']), ['h2', 'h2']);
    assert.equal(fresh[0]?.kind, 'probe');
    assert.equal(fresh[0]?.conditions?.['enc'], 'url');
  });
});

describe('reuse and impact', () => {
  const yaml = lab(
    exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held\nlimitations: [GET only]'),
    `claims:\n  - { id: C, text: Plain over h1, defense: waf, scope: { enc: plain, ch: h1 }, used_in: [Sign-off] }\nenvironments:\n  - id: staging\n    facts: { waf: { version: "5.1.0", config: { ruleset: crs-4.0, paranoia: 2 } } }\n`,
  ).replace('current:\n  waf: { version: "5.0.0", config: { ruleset: crs-4.0, paranoia: 2 } }\n  net: { origin_public: false }\n', '');
  const model = () => {
    const m = loadLabText(yaml.replace('environments:\n', 'environments:\n  - id: prod\n    current: true\n    facts: { waf: { version: "5.0.0", config: { ruleset: crs-4.0, paranoia: 2 } } }\n')).model;
    return m;
  };

  it('says whether a result can be reused somewhere else, and under which conditions it was demonstrated', () => {
    const here = reuseExperiment(model(), 'A');
    assert.equal(here.verdict, 'reusable');
    assert.deepEqual(here.envelope?.conditions, { enc: ['plain'], ch: ['h1'] });
    assert.deepEqual(here.envelope?.limitations, ['GET only']);
    const there = reuseExperiment(model(), 'A', { environment: 'staging' });
    assert.equal(there.verdict, 'not-reusable');
    assert.ok(there.reasons.some((r) => r.includes('waf.version: 5.0.0 → 5.1.0')));
    assert.equal(reuseClaim(model(), 'C', { environment: 'staging' }).verdict, 'not-reusable');
    assert.throws(() => reuseExperiment(model(), 'Z'), /unknown experiment/);
  });

  it('lists what a change invalidates before it is made', () => {
    const r = impact(model(), { overrides: { 'waf.config.ruleset': 'crs-4.1' } });
    assert.deepEqual(r.changes, [{ fact: 'waf.config.ruleset', before: 'crs-4.0', after: 'crs-4.1' }]);
    assert.deepEqual(r.experiments.map((e) => [e.id, e.before, e.after]), [['A', 'valid', 'invalidated']]);
    assert.equal(r.claims[0]?.after, 'stale');
    assert.deepEqual(r.retest, ['A']);
    assert.equal(impact(model(), { overrides: { 'waf.config.unrelated': 'x' } }).claims.length, 0);
  });

  it('records a new experiment with its context captured', () => {
    const { record, warnings } = buildRecord(model(), { id: 'N', defense: 'waf', result: 'held', conditions: { enc: ['url'] }, date: '2026-12-01' });
    assert.deepEqual(record['snapshot'], { waf: { config: { paranoia: '2', ruleset: 'crs-4.0' }, version: '5.0.0' } });
    assert.equal(record['threat'], 'sqli');
    assert.ok(warnings.some((w) => w.includes('conditions not recorded: ch')));
    assert.throws(() => buildRecord(model(), { id: 'A', defense: 'waf', result: 'held', conditions: {} }), /already exists/);
  });
});

describe('examples', () => {
  it('checkout: the story the example tells', () => {
    const r = analyze(checkout());
    const verdicts = Object.fromEntries(r.claims.map((c) => [c.id, c.verdict]));
    assert.deepEqual(verdicts, { 'waf-blocks-sqli': 'overreaching', 'waf-sqli-http1': 'supported', 'login-stops-stuffing': 'contradicted', 'egress-blocks-ssrf': 'overreaching' });
    assert.equal(r.summary.experiments.valid, 4);
    assert.equal(r.summary.experiments.invalidated, 4);
    assert.equal(r.summary.experiments.superseded, 1);
    assert.equal(status(r, 'EXP-2026-079'), 'drifted');
    assert.equal(status(r, 'EXP-2026-025'), 'expired');
    assert.equal(status(r, 'EXP-2026-022'), 'context-lost');
    assert.match(r.summary.headline, /3 of 4 claims go beyond what is demonstrated today/);
    assert.equal(r.next[0]?.experiment, 'EXP-2026-031');
    assert.ok(r.lessons.some((l) => l.kind === 'hidden-variable' && l.detail.includes('synthetic-combo-list')));
    const ids = new Set(r.findings.map((f) => f.detector));
    for (const d of ['no-snapshot', 'invalidated-evidence', 'broken-assumption', 'expired-evidence', 'undeclared-drift', 'claim-overreach', 'claim-contradicted', 'contradictory-results', 'no-invalidators']) assert.ok(ids.has(d), d);
  });

  it('checkout in Spanish', () => {
    const r = analyze(checkout(), { lang: 'es' });
    assert.match(r.summary.headline, /3 de 4 conclusiones van más allá de lo demostrado hoy/);
    assert.ok(r.claims.every((c) => !/[A-Za-z]+ beyond/.test(c.statement)));
  });

  it('EDR lab: regression, learned sensitivity, contradicted claim', () => {
    const r = analyze(single('edr-laboratorio.yaml'), { lang: 'es' });
    assert.deepEqual(r.claims.map((c) => c.verdict), ['contradicted', 'supported']);
    assert.ok(r.lessons.some((l) => l.kind === 'regression' && l.title.includes('8.4.0 → 8.4.2')));
    assert.ok(r.findings.some((f) => f.id === 'learned-sensitivity:edr-credenciales:edr.config.consulta_nube'));
    assert.ok(!r.lessons.some((l) => l.experiments.includes('E-00') && l.kind === 'regression'), 'no regression from a record without context');
  });

  it('healthy lab: every claim demonstrated and nothing to report', () => {
    const r = analyze(single('healthy.yaml'));
    assert.equal(r.claims[0]?.verdict, 'supported');
    assert.equal(r.summary.claimsScore, 100);
    assert.equal(r.findings.length, 0, r.findings.map((f) => f.id).join('\n'));
  });
});

describe('detectors and plugins', () => {
  it('every detector has a unique id and a summary in both languages', () => {
    const seen = new Set<string>();
    for (const d of BUILT_IN_DETECTORS) {
      assert.ok(!seen.has(d.id), d.id);
      seen.add(d.id);
      assert.ok(d.summary.en && d.summary.es, d.id);
    }
    assert.equal(BUILT_IN_DETECTORS.length, 32);
  });

  it('accepted findings stay visible but do not count', () => {
    const yaml = lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')) + 'accepted:\n  - { finding: "no-inputs:", reason: inputs live in the test repo }\n';
    const r = run(yaml);
    const f = r.findings.find((x) => x.id === 'no-inputs:A');
    assert.equal(f?.accepted?.reason, 'inputs live in the test repo');
    assert.equal(r.summary.findings.low, r.findings.filter((x) => x.severity === 'low' && !x.accepted).length);
  });

  it('a failing plugin never breaks the analysis', () => {
    const plugin: AdversaryMemoryPlugin = {
      name: 'broken',
      detectors: [
        { id: 'boom', category: 'evidence', summary: { en: 'x', es: 'x' }, detect: () => { throw new Error('kaput'); } },
        { id: 'ok', category: 'evidence', summary: { en: 'x', es: 'x' }, detect: (ctx) => [{ key: 'k', severity: 'low', title: ctx.t('Hello', 'Hola'), explanation: '', suggestion: '' }] },
      ],
    };
    const r = run(lab(exp('A', '2026-11-20', 'conditions: { enc: plain, ch: h1 }\nresult: held')), { plugins: [plugin], lang: 'es' });
    assert.ok(r.warnings.some((w) => w.includes('boom') && w.includes('kaput')));
    assert.equal(r.findings.find((f) => f.id === 'ok:k')?.title, 'Hola');
  });

  it('JSON reports are plain data', () => {
    const r = analyze(checkout());
    assert.deepEqual(JSON.parse(JSON.stringify(r)).summary, r.summary);
    assert.ok(parseYaml('a: 1').value);
  });
});
