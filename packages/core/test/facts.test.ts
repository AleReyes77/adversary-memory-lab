import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { checkAssumptions, checkInvalidators, compareValues, drift, flattenFacts, parseDuration, parseInvalidator, parseVersion } from '@adversary-memory/core';

const inv = (raw: string) => {
  const i = parseInvalidator(raw);
  assert.ok(i, `invalidator ${raw}`);
  return i;
};

describe('facts', () => {
  it('flattens nested facts into dotted paths', () => {
    assert.deepEqual(flattenFacts({ waf: { version: '5.0.0', config: { paranoia: 2, rules: ['a', 'b'] } } }), {
      'waf.version': '5.0.0',
      'waf.config.paranoia': '2',
      'waf.config.rules': 'a, b',
    });
  });

  it('reads and orders versions and numbers', () => {
    assert.deepEqual(parseVersion('v5.2.1'), [5, 2, 1, '']);
    assert.deepEqual(parseVersion('4'), [4, 0, 0, '']);
    assert.equal(compareValues('4.10.0', '4.9.9'), 1);
    assert.equal(compareValues('5.1.0-rc.1', '5.1.0'), -1);
    assert.equal(compareValues('2', '10'), -1);
    assert.equal(compareValues('crs-3.3', 'crs-4.0'), undefined);
  });

  it('parses invalidator rules in English and Spanish', () => {
    assert.deepEqual(inv('waf.version@minor'), { fact: 'waf.version', prefix: false, when: 'minor', raw: 'waf.version@minor' });
    assert.equal(inv('waf.config.*').prefix, true);
    assert.equal(inv('waf.config.*').fact, 'waf.config');
    assert.equal(inv('waf.config.paranoia@baja').when, 'decrease');
    assert.equal(parseInvalidator('waf.version@sometimes'), undefined);
  });

  it('applies every change rule', () => {
    const snap = { 'waf.version': '4.3.0', 'waf.config.paranoia': '2', 'waf.config.ruleset': 'crs-3.3' };
    const hit = (raw: string, target: Record<string, string>) => checkInvalidators([inv(raw)], snap, target).triggered.length > 0;
    assert.equal(hit('waf.version@minor', { ...snap, 'waf.version': '4.3.7' }), false, 'patch is not minor');
    assert.equal(hit('waf.version@minor', { ...snap, 'waf.version': '4.4.0' }), true);
    assert.equal(hit('waf.version@major', { ...snap, 'waf.version': '4.9.0' }), false);
    assert.equal(hit('waf.version@major', { ...snap, 'waf.version': '5.0.0' }), true);
    assert.equal(hit('waf.version@patch', { ...snap, 'waf.version': '4.3.1' }), true);
    assert.equal(hit('waf.config.paranoia@decrease', { ...snap, 'waf.config.paranoia': '3' }), false);
    assert.equal(hit('waf.config.paranoia@decrease', { ...snap, 'waf.config.paranoia': '1' }), true);
    assert.equal(hit('waf.config.paranoia@increase', { ...snap, 'waf.config.paranoia': '3' }), true);
    assert.equal(hit('waf.config.*', { ...snap, 'waf.config.ruleset': 'crs-4.0' }), true);
    assert.equal(hit('waf.config.*', { ...snap, 'waf.config.new_flag': 'on' }), true, 'a new key under the prefix is a change');
    assert.equal(hit('waf.config.*', snap), false);
    assert.equal(hit('waf.version', snap), false);
  });

  it('cannot compare what was never recorded', () => {
    const r = checkInvalidators([inv('waf.version'), inv('db.config.*')], { 'waf.mode': 'block' }, { 'waf.version': '5', 'db.config.x': '1' });
    assert.deepEqual(r.triggered, []);
    assert.deepEqual(r.unknown.sort(), ['db.config.*', 'waf.version']);
  });

  it('reports undeclared drift only for components the snapshot describes', () => {
    const snap = { 'waf.version': '1', 'waf.config.a': 'x', 'api.version': '2' };
    const target = { 'waf.version': '2', 'waf.config.a': 'y', 'api.version': '2', 'other.version': '9' };
    const d = drift(snap, target, [inv('waf.version')]);
    assert.deepEqual(d.changes, [{ fact: 'waf.config.a', before: 'x', after: 'y' }]);
    assert.deepEqual(drift({ 'gone.version': '1' }, target, []).unknown, ['gone.*']);
  });

  it('checks assumptions tied to facts', () => {
    const a = [
      { text: 'origin private', fact: 'net.public', expect: { op: 'equals' as const, value: 'false' } },
      { text: 'paranoia at least 2', fact: 'waf.paranoia', expect: { op: 'min' as const, value: '2' } },
      { text: 'mode allowed', fact: 'waf.mode', expect: { op: 'in' as const, value: ['block', 'challenge'] } },
      { text: 'prose only' },
    ];
    const r = checkAssumptions(a, { 'net.public': 'true', 'waf.paranoia': '3', 'waf.mode': 'detect' });
    assert.deepEqual(r.broken.map((b) => b.text), ['origin private', 'mode allowed']);
    assert.deepEqual(checkAssumptions(a, {}).unknown, ['net.public', 'waf.paranoia', 'waf.mode']);
  });

  it('parses durations', () => {
    assert.equal(parseDuration('180d'), 180);
    assert.equal(parseDuration('26w'), 182);
    assert.equal(parseDuration('6m'), 180);
    assert.equal(parseDuration('1y'), 365);
    assert.equal(parseDuration('6 meses'), 180);
    assert.equal(parseDuration('1 año'), 365);
    assert.equal(parseDuration(90), 90);
    assert.equal(parseDuration('soon'), undefined);
  });
});
