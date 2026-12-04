import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { loadLab, loadLabText, ModelError, parseYaml, toYaml } from '@adversary-memory/core';

const LAB = `
lab: { name: Test lab }
current:
  waf: { version: "5.0.0", config: { ruleset: crs-4.0 } }
dimensions:
  channel: [http1, http2]
defenses:
  - id: waf
    component: waf
    threats: [sqli]
    invalidated_by: [waf.version@minor]
`;

const issues = (fn: () => unknown): string[] => {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof ModelError, String(error));
    return error.issues.map((i) => `${i.line ?? '-'}: ${i.message}`);
  }
  assert.fail('expected a ModelError');
};

describe('model', () => {
  it('reads a lab with experiments in other files, in any order', () => {
    const { model } = loadLab([
      { file: 'experiments/b.yaml', text: 'id: B\ndefense: waf\ndate: 2026-11-02\nconditions: { channel: http2 }\nresult: failed\n' },
      { file: 'lab.yaml', text: LAB },
      { file: 'experiments/a.yaml', text: 'experiments:\n  - id: A\n    defense: waf\n    date: 2026-11-01\n    conditions: { channel: http1 }\n    result: held\n' },
    ]);
    assert.equal(model.name, 'Test lab');
    assert.deepEqual(model.experiments.map((e) => e.id), ['A', 'B'], 'sorted by date');
    assert.equal(model.environments[0]?.current, true);
    assert.equal(model.environments[0]?.facts['waf.config.ruleset'], 'crs-4.0');
    assert.equal(model.experiments[0]?.invalidatedBy[0]?.raw, 'waf.version@minor', 'inherited from the defense');
  });

  it('reads Spanish keys and values', () => {
    const { model } = loadLabText(`
laboratorio: { nombre: Lab, politica: { vigencia: 6m, confianza_minima: 0.7 } }
entornos:
  - id: prod
    actual: true
    hechos: { edr: { version: "8.4.2" } }
dimensiones:
  privilegio: [admin, system]
defensas:
  - id: edr
    componente: edr
    criticidad: critica
    amenazas: [volcado]
    invalida_si: [edr.version@menor]
conclusiones:
  - texto: El EDR detecta todo
    defensa: edr
    alcance: { privilegio: todos }
    usada_en: [ISO 27001]
experimentos:
  - id: E1
    defensa: edr
    fecha: 2026-11-01
    condiciones: { privilegio: [admin, system] }
    resultado: falló
    supuestos:
      - { texto: LSASS protegido, hecho: edr.lsass, espera: { no: off } }
    reproducibilidad: { nivel: script, repeticiones: 2, consistente: true }
`);
    assert.equal(model.policy.validFor, 180);
    assert.equal(model.policy.minConfidence, 0.7);
    assert.equal(model.defenses[0]?.criticality, 'critical');
    assert.equal(model.defenses[0]?.invalidatedBy[0]?.when, 'minor');
    assert.equal(model.experiments[0]?.result, 'failed');
    assert.deepEqual(model.experiments[0]?.cases[0]?.conditions, { privilegio: ['admin', 'system'] });
    assert.deepEqual(model.experiments[0]?.assumptions[0]?.expect, { op: 'not', value: 'off' });
    assert.equal(model.experiments[0]?.reproducibility.level, 'scripted');
    assert.deepEqual(model.claims[0]?.scope, {}, '"todos" means every value');
  });

  it('builds cases, derives the result and normalizes values', () => {
    const { model, warnings } = loadLabText(`${LAB}
experiments:
  - id: S
    defense: waf
    date: 2026-11-01
    conditions: { channel: HTTP1 }
    cases:
      - { channel: http2, result: blocked }
      - { result: bypassed }
`);
    const e = model.experiments[0];
    assert.equal(e?.result, 'partial');
    assert.deepEqual(e?.cases.map((c) => [c.conditions['channel'], c.result]), [[['http2'], 'held'], [['http1'], 'failed']]);
    assert.equal(warnings.length, 0, warnings.join('\n'));
  });

  it('creates undeclared dimensions from the records, with a warning', () => {
    const { model, warnings } = loadLabText(`${LAB}
experiments:
  - { id: X, defense: waf, date: 2026-11-01, conditions: { auth: session }, result: held }
`);
    assert.deepEqual(model.dimensions.find((d) => d.id === 'auth')?.values, ['session']);
    assert.ok(warnings.some((w) => w.includes('dimension "auth" is not declared')));
  });

  it('warns about unknown fields with a hint, and versions read as numbers', () => {
    const { warnings } = loadLabText(`${LAB}
experiments:
  - id: X
    defense: waf
    date: 2026-11-01
    resutl: held
    result: held
    snapshot: { waf: { version: 4.10 } }
`);
    assert.ok(warnings.some((w) => w.includes('unknown field "resutl"') && w.includes('did you mean "result"')), warnings.join('\n'));
    assert.ok(warnings.some((w) => w.includes('quote versions')), warnings.join('\n'));
  });

  it('reports every problem with its file and line', () => {
    const found = issues(() =>
      loadLabText(`${LAB}
experiments:
  - id: X
    defense: wfa
    date: 2026-13-45
    result: maybe
`),
    );
    assert.ok(found.some((m) => m.includes('not a valid date')), found.join('\n'));
    assert.ok(found.some((m) => m.includes('unknown result "maybe"')), found.join('\n'));
    const second = issues(() => loadLabText(`${LAB}\nexperiments:\n  - { id: X, defense: wfa, date: 2026-11-01, result: held }\n`));
    assert.ok(second.some((m) => m.includes('unknown defense "wfa"') && m.includes('did you mean "waf"')), second.join('\n'));
  });

  it('rejects duplicate experiment ids across files', () => {
    const found = issues(() =>
      loadLab([
        { file: 'lab.yaml', text: LAB },
        { file: 'a.yaml', text: 'id: X\ndefense: waf\ndate: 2026-11-01\nresult: held\n' },
        { file: 'b.yaml', text: 'id: X\ndefense: waf\ndate: 2026-11-02\nresult: held\n' },
      ]),
    );
    assert.ok(found.some((m) => m.includes('duplicate experiment id "X"')));
  });

  it('rejects prototype pollution keys and YAML anchors', () => {
    assert.throws(() => parseYaml('__proto__: { polluted: true }\n'), /not allowed/);
    assert.throws(() => parseYaml('a: &x 1\nb: *x\n'), /Anchors, aliases and tags/);
    assert.equal(({} as Record<string, unknown>)['polluted'], undefined);
  });

  it('bounds the condition space of a defense', () => {
    const values = Array.from({ length: 30 }, (_, i) => `v${i}`).join(', ');
    const found = issues(() =>
      loadLabText(`
current: { waf: { version: "1" } }
dimensions:
  a: [${values}]
  b: [${values}]
  c: [${values}]
defenses:
  - { id: waf, threats: [x], dimensions: [a, b, c] }
`),
    );
    assert.ok(found.some((m) => m.includes('condition combinations')));
  });

  it('writes YAML that reads back identically', () => {
    const data = { id: 'X', snapshot: { waf: { version: '4.10', flag: 'true', mode: 'block' } }, list: ['a: b', 'c'], n: 3 };
    assert.deepEqual(parseYaml(toYaml(data)).value, data);
  });
});
