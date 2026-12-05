import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyze, impact, impactToMarkdown, impactToText, loadLabText, mapToText, reuseExperiment, reuseToText, toHtml, toMarkdown, toSarif, toText } from '@adversary-memory/core';

const EVIL = '<script>alert(1)</script><img src=x onerror=alert(2)>';
const LAB = `
lab: { name: "${EVIL}", as_of: 2026-12-01 }
current:
  waf: { version: "5.0.0", note: "<svg onload=alert(3)>" }
dimensions:
  ch: [h1, "h2<b>"]
defenses:
  - id: waf
    name: "WAF ${EVIL}"
    component: waf
    threats: [sqli]
    invalidated_by: [waf.version@minor]
claims:
  - { id: c1, text: "Blocks [link](http://evil.example) ${EVIL}", defense: waf, used_in: ["Report | ${EVIL}"] }
experiments:
  - id: E1
    defense: waf
    date: 2026-11-20
    threat: sqli
    conditions: { ch: h1 }
    result: held
    snapshot: { waf: { version: "5.0.0" } }
    notes: "\\u001b[31mred\\u001b[0m"
    limitations: ["${EVIL}"]
`;

const report = (lang: 'en' | 'es' = 'en') => analyze(loadLabText(LAB).model, { lang });

describe('renderers', () => {
  it('HTML escapes every record string and contains no script', () => {
    const html = toHtml(report());
    assert.ok(!/<script/i.test(html));
    assert.ok(!/<img/i.test(html));
    assert.ok(!/<svg onload/i.test(html));
    assert.ok(!/onerror=alert/.test(html.replace(/&[a-z#0-9]+;/g, '')) || !html.includes('onerror=alert(2)>'));
    assert.ok(html.includes('&lt;script&gt;'));
    assert.match(html, /Content-Security-Policy" content="default-src 'none'/);
    assert.ok(html.includes('ADVERSARY MEMORY LAB'));
  });

  it('HTML renders in Spanish', () => {
    const html = toHtml(report('es'));
    assert.match(html, /<html lang="es">/);
    assert.ok(html.includes('Mapa de condiciones'));
  });

  it('HTML gauge labels wrap inside the ring on narrow screens', () => {
    // "MEMORIA VIGENTE" fits a 92px box on one line but not the circle at that height: the label must wrap.
    const html = toHtml(report('es'));
    assert.match(html, /@media \(max-width:760px\)\{[^\n]*\.gauge span\{[^}]*max-width:74px/);
    assert.match(html, /@media \(max-width:380px\)\{main\{padding:28px 14px 48px\}/);
  });

  it('Markdown escapes links, tables and HTML', () => {
    const md = toMarkdown(report());
    assert.ok(!md.includes('[link](http'));
    assert.ok(!md.includes('<script>'));
    assert.ok(md.includes('Report \\| '));
  });

  it('text strips terminal control sequences from records', () => {
    const r = report();
    const text = toText(r, { color: false });
    assert.ok(!text.includes('\u001b'));
    assert.ok(mapToText(r).includes('● held'));
  });

  it('SARIF 2.1.0 points at the record files', () => {
    const sarif = JSON.parse(toSarif(report()));
    assert.equal(sarif.version, '2.1.0');
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, 'adversary-memory-lab');
    assert.ok(run.results.length > 0);
    assert.ok(run.results.every((r: { ruleIndex: number; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }) => r.ruleIndex >= 0 && r.locations[0]?.physicalLocation.artifactLocation.uri === 'lab.yaml'));
  });

  it('reuse and impact read well in both languages', () => {
    const model = loadLabText(LAB).model;
    const reuse = reuseExperiment(model, 'E1', { overrides: { 'waf.version': '5.1.0' }, lang: 'es' });
    const text = reuseToText(reuse);
    assert.match(text, /NO REUTILIZABLE/);
    assert.match(text, /Demostrado solo para/);
    const im = impact(model, { overrides: { 'waf.version': '5.1.0' } });
    assert.match(impactToText(im), /What changes in “current” if waf\.version = 5\.1\.0/);
    assert.match(impactToMarkdown(im), /waf\.version/);
  });
});
