// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import {
  analyze,
  atOrAbove,
  auditToText,
  buildRecord,
  BUILT_IN_DETECTORS,
  categoryLabel,
  CELL_STATES,
  cellLabel,
  experimentsToText,
  impact,
  impactToMarkdown,
  impactToText,
  lessonsToText,
  loadLab,
  mapToText,
  ModelError,
  nextToText,
  parseCategories,
  parseLang,
  parseSeverity,
  REPRO_FACTOR,
  reuseClaim,
  reuseExperiment,
  reuseToText,
  STATUS_BASE,
  STATUSES,
  statusLabel,
  toHtml,
  toMarkdown,
  toSarif,
  toText,
  toYaml,
  VERSION,
  type AdversaryMemoryPlugin,
  type Evidence,
  type Facts,
  type Lang,
  type LabModel,
  type Report,
  type ReproLevel,
  type Result,
} from '@adversary-memory/core';
import { type ParsedArgs, pairs, parseArgs, rawValues, UsageError, value, values } from './args.js';
import { type LabLocation, readLab } from './files.js';
import { loadPlugins } from './plugins.js';
import { EXPERIMENT_EN, EXPERIMENT_ES, LAB_EN, LAB_ES } from './templates.js';

export interface CliIO {
  stdout(text: string): void;
  stderr(text: string): void;
  env: Record<string, string | undefined>;
  cwd: string;
  isTTY: boolean;
  columns: number;
}

const FORMATS = ['text', 'md', 'json', 'html', 'sarif'] as const;
type Format = (typeof FORMATS)[number];

export function usage(): string {
  return `Adversary Memory Lab ${VERSION} — remembers the exact conditions under which each defense held or failed,
and stops a result from being reused outside them.

Usage: adversary-memory <command> <lab> [options]      (alias: aml)
       <lab> is a record file or a folder of records (one file per experiment)

Understand the memory
  analyze <lab>                 Full report: claims, condition map, experiments, lessons, next experiments
  map <lab> [--defense id]      Where each defense held, failed or was never tested (judged against today)
  audit <lab>                   Is every claim demonstrated under the conditions it speaks about? (exit 1 if not)
  experiments <lab>             Every experiment judged against the present: valid, drifted, expired, invalidated…
  lessons <lab>                 How the defenses fail: conditions, environment facts, regressions, hidden variables
  next <lab>                    Next experiments: re-runs that restore claims, then untested condition pairs

Before reusing a result or making a change
  reuse <lab> <experiment|claim> [--env id] [--set fact=value]   Can this result be reused there? (exit 1 if not)
  impact <lab> (--set fact=value … | --env id)                  What would this change invalidate? (exit 1 if a claim weakens)

Grow the memory
  record <lab> --defense id --result held|failed|partial|inconclusive [--condition dim=value …]
                                Write a new experiment record with the environment captured automatically
  run <lab> --defense id [--condition dim=value …] -- <command> [args…]
                                Run YOUR test command, map its exit code to a result (0 held, 1 failed, other
                                inconclusive), keep its output as hashed evidence and record the experiment
  init [folder]                 Write a commented starter lab (--lang es for Spanish)
  validate <lab>                Check the records only
  explain [detector|validity]   What each detector looks for and how validity is computed

Options
  -f, --format <text|md|json|html|sarif>     -o, --out <file>   (format from the extension)
  -l, --lang <en|es>            Language of reports (also ADVERSARY_MEMORY_LANG)
  -e, --env <id>                Judge against this environment instead of the current one
  -s, --set <fact=value>        Override a fact of the environment ("what if"); repeatable
  --as-of <YYYY-MM-DD>          Reference date (default: the lab's as_of, else today)
  --fail-on <critical|high|medium|low>   (analyze) exit 1 when an open finding reaches this severity
  --fail-on <claims|experiments|none>    (impact) what makes the command fail (default: claims)
  --strict                      (audit) weak claims fail too · (reuse) "caution" fails too
  --only <categories>           Run only these detector categories
  --plugin <path|package>       Load extra detectors (also ADVERSARY_MEMORY_PLUGINS)
  --limit <n> | --all           How many entries to list
  --verbose                     Show confidence factors, timelines and accepted findings
  --force                       Allow overwriting files     --no-color   No colors

Record options: --id --title --threat --technique --by --date --evidence <file|url> --limitation <text>
  --assumption <text> --script <how to repeat it> --metric name=number --input key=value --env --set
Run options: --held-exit <codes> (default 0) --failed-exit <codes> (default 1) --timeout <seconds> --log <file>

Exit codes: 0 ok · 1 threshold reached, claim not demonstrated or result not reusable · 2 usage or record error
`;
}

const errorCode = (error: unknown): string | undefined => (error as NodeJS.ErrnoException | undefined)?.code;

function writeNew(full: string, display: string, content: string, overwrite: boolean): void {
  try {
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, { flag: overwrite ? 'w' : 'wx' });
  } catch (error) {
    if (errorCode(error) === 'EEXIST') throw new UsageError(`${display} already exists (use --force to overwrite)`);
    throw error;
  }
}

function writeOut(path: string, content: string, io: CliIO, force: boolean, protect: string[] = []): string {
  const full = resolve(io.cwd, path);
  if (protect.some((p) => resolve(io.cwd, p) === full)) throw new UsageError(`Refusing to overwrite the record file ${path}`);
  // Reports may be regenerated in place; anything else needs --force.
  writeNew(full, path, content, force || /\.(html|md|json|sarif|txt)$/i.test(full));
  return full;
}

function formatOf(args: ParsedArgs, allowed: readonly string[] = FORMATS): Format {
  const f = (value(args, 'format') ?? (value(args, 'out')?.match(/\.(html|md|json|sarif)$/i)?.[1]?.toLowerCase() ?? 'text')) as Format;
  if (!allowed.includes(f)) throw new UsageError(`Unknown format "${f}". Use ${allowed.join(', ')}`);
  return f;
}

function langOf(args: ParsedArgs, io: CliIO): Lang {
  try {
    return parseLang(value(args, 'lang') ?? io.env['ADVERSARY_MEMORY_LANG']);
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
}

function colorOf(args: ParsedArgs, io: CliIO, toFile: boolean): boolean {
  if (toFile || args.flags.has('no-color') || io.env['NO_COLOR'] !== undefined) return false;
  return args.flags.has('color') || io.isTTY;
}

function limitOf(args: ParsedArgs): number | undefined {
  if (args.flags.has('all')) return Number.MAX_SAFE_INTEGER;
  const l = value(args, 'limit');
  if (l === undefined) return undefined;
  const n = Number(l);
  if (!Number.isInteger(n) || n < 1) throw new UsageError('--limit must be a positive whole number');
  return n;
}

function overridesOf(args: ParsedArgs): Facts {
  const out: Facts = {};
  for (const [k, v] of pairs(args, 'set')) out[k] = v;
  return out;
}

function asOfOf(args: ParsedArgs): string | undefined {
  const d = value(args, 'as-of');
  if (d !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(d)) throw new UsageError('--as-of must be YYYY-MM-DD');
  return d;
}

interface Loaded {
  model: LabModel;
  warnings: string[];
  lab: LabLocation;
}

function load(args: ParsedArgs, io: CliIO, what = 'a lab file or folder'): Loaded {
  const path = args.positional[0];
  if (!path) throw new UsageError(`Missing ${what}. Try: adversary-memory ${args.command ?? 'analyze'} examples/checkout`);
  const lab = readLab(path, io.cwd);
  const { model, warnings } = loadLab(lab.sources);
  return { model, warnings, lab };
}

async function pluginsOf(args: ParsedArgs, io: CliIO): Promise<AdversaryMemoryPlugin[]> {
  const specs = [...values(args, 'plugin'), ...(io.env['ADVERSARY_MEMORY_PLUGINS'] ?? '').split(',').map((s) => s.trim()).filter(Boolean)];
  if (specs.length === 0) return [];
  try {
    return await loadPlugins(specs, io.cwd);
  } catch (error) {
    throw new UsageError(`Cannot load plugin: ${(error as Error).message}`);
  }
}

async function report(args: ParsedArgs, io: CliIO, loaded: Loaded): Promise<Report> {
  const only = value(args, 'only');
  const asOf = asOfOf(args);
  const env = value(args, 'env');
  const overrides = overridesOf(args);
  let categories;
  try {
    categories = only ? parseCategories(only) : undefined;
  } catch (error) {
    throw new UsageError((error as Error).message);
  }
  return analyze(
    loaded.model,
    {
      lang: langOf(args, io),
      ...(asOf ? { asOf } : {}),
      ...(env ? { environment: env } : {}),
      ...(Object.keys(overrides).length ? { overrides } : {}),
      ...(categories ? { only: categories } : {}),
      plugins: await pluginsOf(args, io),
    },
    loaded.warnings,
  );
}

function emit(args: ParsedArgs, io: CliIO, content: string, loaded?: Loaded): void {
  const out = value(args, 'out');
  if (!out) {
    io.stdout(content);
    return;
  }
  const full = writeOut(out, content, io, args.flags.has('force'), loaded?.lab.sources.map((s) => s.file) ?? []);
  if (!args.flags.has('quiet')) io.stderr(`→ ${relative(io.cwd, full).replace(/\\/g, '/') || full}\n`);
}

function width(io: CliIO, args: ParsedArgs): number {
  const w = value(args, 'width');
  if (w) return Math.max(40, Math.min(200, Number(w) || 100));
  return Math.max(60, Math.min(120, io.columns || 100));
}

// ───────────────────────────── Commands ─────────────────────────────

async function cmdAnalyze(args: ParsedArgs, io: CliIO): Promise<number> {
  const loaded = load(args, io);
  const r = await report(args, io, loaded);
  const format = formatOf(args);
  const toFile = !!value(args, 'out');
  const limit = limitOf(args);
  const opts = { color: colorOf(args, io, toFile), width: width(io, args), verbose: args.flags.has('verbose'), ...(limit ? { limit } : {}) };
  const content =
    format === 'json' ? `${JSON.stringify(r, null, 2)}\n` : format === 'md' ? toMarkdown(r, limit ?? 15) : format === 'html' ? toHtml(r) : format === 'sarif' ? toSarif(r) : toText(r, opts);
  emit(args, io, content, loaded);
  const failOn = value(args, 'fail-on');
  if (failOn) {
    let threshold;
    try {
      threshold = parseSeverity(failOn);
    } catch (error) {
      throw new UsageError((error as Error).message);
    }
    if (r.findings.some((f) => !f.accepted && atOrAbove(f.severity, threshold))) return 1;
  }
  return 0;
}

async function cmdSimple(args: ParsedArgs, io: CliIO, kind: 'map' | 'experiments' | 'lessons' | 'next'): Promise<number> {
  const loaded = load(args, io);
  const r = await report(args, io, loaded);
  const format = formatOf(args, ['text', 'json']);
  const limit = limitOf(args);
  const opts = { color: colorOf(args, io, !!value(args, 'out')), width: width(io, args), verbose: args.flags.has('verbose'), ...(limit ? { limit } : {}) };
  if (kind === 'map') {
    const defense = value(args, 'defense');
    if (defense && !r.defenses.some((d) => d.id === defense)) throw new UsageError(`Unknown defense "${defense}". Defenses: ${r.defenses.map((d) => d.id).join(', ')}`);
    emit(args, io, format === 'json' ? `${JSON.stringify(defense ? r.defenses.filter((d) => d.id === defense) : r.defenses, null, 2)}\n` : mapToText(r, { ...opts, ...(defense ? { defense } : {}) }), loaded);
  } else if (kind === 'experiments') {
    emit(args, io, format === 'json' ? `${JSON.stringify(r.experiments, null, 2)}\n` : experimentsToText(r, opts), loaded);
  } else if (kind === 'lessons') {
    emit(args, io, format === 'json' ? `${JSON.stringify(r.lessons, null, 2)}\n` : lessonsToText(r, opts), loaded);
  } else {
    emit(args, io, format === 'json' ? `${JSON.stringify(r.next.slice(0, limit ?? r.next.length), null, 2)}\n` : nextToText(r, opts), loaded);
  }
  return 0;
}

async function cmdAudit(args: ParsedArgs, io: CliIO): Promise<number> {
  const loaded = load(args, io);
  const r = await report(args, io, loaded);
  const format = formatOf(args, ['text', 'json', 'md']);
  const opts = { color: colorOf(args, io, !!value(args, 'out')), width: width(io, args), verbose: args.flags.has('verbose') };
  emit(args, io, format === 'json' ? `${JSON.stringify(r.claims, null, 2)}\n` : format === 'md' ? toMarkdown(r) : auditToText(r, opts), loaded);
  const strict = args.flags.has('strict');
  return r.claims.some((c) => c.verdict !== 'supported' && !(c.verdict === 'weak' && !strict)) ? 1 : 0;
}

async function cmdReuse(args: ParsedArgs, io: CliIO): Promise<number> {
  const loaded = load(args, io);
  const id = args.positional[1];
  if (!id) throw new UsageError('Missing the experiment or claim to reuse. Try: adversary-memory reuse examples/checkout EXP-2026-014');
  const lang = langOf(args, io);
  const asOf = asOfOf(args);
  const env = value(args, 'env');
  const overrides = overridesOf(args);
  const target = { lang, ...(asOf ? { asOf } : {}), ...(env ? { environment: env } : {}), ...(Object.keys(overrides).length ? { overrides } : {}) };
  let r;
  if (loaded.model.experiments.some((e) => e.id === id)) r = reuseExperiment(loaded.model, id, target);
  else if (loaded.model.claims.some((c) => c.id === id)) r = reuseClaim(loaded.model, id, target);
  else r = reuseExperiment(loaded.model, id, target); // throws with a "did you mean"
  const format = formatOf(args, ['text', 'json']);
  emit(args, io, format === 'json' ? `${JSON.stringify(r, null, 2)}\n` : reuseToText(r, { color: colorOf(args, io, !!value(args, 'out')), width: width(io, args) }), loaded);
  if (r.verdict === 'not-reusable') return 1;
  if (r.verdict === 'caution' && args.flags.has('strict')) return 1;
  return 0;
}

async function cmdImpact(args: ParsedArgs, io: CliIO): Promise<number> {
  const loaded = load(args, io);
  const overrides = overridesOf(args);
  const env = value(args, 'env');
  if (!env && Object.keys(overrides).length === 0) throw new UsageError('impact needs the change: --set fact=value (repeatable) and/or --env <environment>');
  const asOf = asOfOf(args);
  const r = impact(loaded.model, { lang: langOf(args, io), ...(asOf ? { asOf } : {}), ...(env ? { environment: env } : {}), ...(Object.keys(overrides).length ? { overrides } : {}) });
  const format = formatOf(args, ['text', 'json', 'md']);
  emit(args, io, format === 'json' ? `${JSON.stringify(r, null, 2)}\n` : format === 'md' ? impactToMarkdown(r) : impactToText(r, { color: colorOf(args, io, !!value(args, 'out')), width: width(io, args) }), loaded);
  const failOn = value(args, 'fail-on') ?? 'claims';
  if (!['claims', 'experiments', 'none'].includes(failOn)) throw new UsageError('--fail-on for impact must be claims, experiments or none');
  if (failOn === 'claims' && r.claims.some((c) => c.worse)) return 1;
  if (failOn === 'experiments' && r.experiments.some((e) => e.worse)) return 1;
  return 0;
}

const RESULT_WORDS: Record<string, Result> = { held: 'held', failed: 'failed', partial: 'partial', inconclusive: 'inconclusive', resistio: 'held', fallo: 'failed', parcial: 'partial', 'no-concluyente': 'inconclusive' };

function conditionsOf(args: ParsedArgs): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [k, v] of pairs(args, 'condition')) out[k] = [...new Set([...(out[k] ?? []), ...v.split('|').map((x) => x.trim()).filter(Boolean)])];
  return out;
}

function nextId(model: LabModel, date: string): string {
  const prefix = `EXP-${date}-`;
  let n = model.experiments.filter((e) => e.id.startsWith(prefix)).length + 1;
  while (model.experiments.some((e) => e.id === `${prefix}${String(n).padStart(2, '0')}`)) n += 1;
  return `${prefix}${String(n).padStart(2, '0')}`;
}

interface RecordArgs {
  result: Result;
  evidence?: Evidence[];
  metrics?: Record<string, number>;
  reproducibility?: { level: ReproLevel; script?: string; reruns?: number; consistent?: boolean };
  extraLimitations?: string[];
}

function writeRecord(args: ParsedArgs, io: CliIO, loaded: Loaded, extra: RecordArgs): { id: string; path?: string } {
  const defense = value(args, 'defense');
  if (!defense) throw new UsageError('--defense is required');
  const date = value(args, 'date') ?? new Date().toISOString().slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new UsageError('--date must be YYYY-MM-DD');
  const id = value(args, 'id') ?? nextId(loaded.model, date);
  const metrics: Record<string, number> = { ...(extra.metrics ?? {}) };
  for (const [k, v] of pairs(args, 'metric')) {
    const n = Number(v);
    if (!Number.isFinite(n)) throw new UsageError(`--metric ${k} must be a number`);
    metrics[k] = n;
  }
  const inputs: Record<string, string | number> = {};
  for (const [k, v] of pairs(args, 'input')) inputs[k] = /^\d+$/.test(v) ? Number(v) : v;
  const evidence: Evidence[] = [...(extra.evidence ?? []), ...rawValues(args, 'evidence').map((ref) => ({ kind: /^https?:/i.test(ref) ? 'link' : 'file', ref }))];
  const script = value(args, 'script');
  const env = value(args, 'env');
  const overrides = overridesOf(args);
  const title = value(args, 'title');
  const threat = value(args, 'threat');
  const technique = value(args, 'technique');
  const by = value(args, 'by');
  const { record, warnings } = buildRecord(loaded.model, {
    id,
    defense,
    result: extra.result,
    date,
    ...(title ? { title } : {}),
    ...(threat ? { threat } : {}),
    ...(technique ? { technique } : {}),
    ...(by ? { by } : {}),
    conditions: conditionsOf(args),
    ...(env ? { environment: env } : {}),
    ...(Object.keys(overrides).length ? { overrides } : {}),
    ...(Object.keys(inputs).length ? { inputs } : {}),
    ...(Object.keys(metrics).length ? { metrics } : {}),
    evidence,
    limitations: [...rawValues(args, 'limitation'), ...(extra.extraLimitations ?? [])],
    assumptions: rawValues(args, 'assumption'),
    reproducibility: extra.reproducibility ?? (script ? { level: 'scripted', script } : { level: 'manual' }),
  });
  const yaml = `# Recorded by Adversary Memory Lab ${VERSION} on ${new Date().toISOString()}\n${toYaml(record)}`;
  for (const w of warnings) io.stderr(`! ${w}\n`);
  const out = value(args, 'out');
  if (out === '-' || (!out && !loaded.lab.isDirectory)) {
    io.stdout(yaml);
    return { id };
  }
  const target = out ? resolve(io.cwd, out) : join(loaded.lab.path, 'experiments', `${id}.yaml`);
  writeNew(target, relative(io.cwd, target), yaml, args.flags.has('force'));
  const shown = relative(io.cwd, target).replace(/\\/g, '/');
  io.stderr(`→ ${shown}\n`);
  return { id, path: shown };
}

function cmdRecord(args: ParsedArgs, io: CliIO): number {
  const loaded = load(args, io);
  const r = value(args, 'result');
  if (!r) throw new UsageError('--result is required (held, failed, partial or inconclusive)');
  const result = RESULT_WORDS[r.toLowerCase()];
  if (!result) throw new UsageError(`Unknown result "${r}". Use held, failed, partial or inconclusive`);
  writeRecord(args, io, loaded, { result });
  return 0;
}

function exitCodes(args: ParsedArgs, name: string, fallback: number[]): number[] {
  const list = values(args, name);
  if (list.length === 0) return fallback;
  return list.map((v) => {
    const n = Number(v);
    if (!Number.isInteger(n)) throw new UsageError(`--${name} expects whole numbers`);
    return n;
  });
}

function cmdRun(args: ParsedArgs, io: CliIO): number {
  const loaded = load(args, io);
  const [command, ...commandArgs] = args.rest;
  if (!command) throw new UsageError('run needs the test command after "--", e.g. adversary-memory run lab --defense waf-sqli -- node tests/sqli.mjs');
  const held = exitCodes(args, 'held-exit', [0]);
  const failed = exitCodes(args, 'failed-exit', [1]);
  const timeoutText = value(args, 'timeout');
  const timeout = timeoutText ? Number(timeoutText) : 600;
  if (!Number.isFinite(timeout) || timeout <= 0) throw new UsageError('--timeout must be a number of seconds');
  const started = Date.now();
  // The command is the one the user typed: nothing from the records is ever executed. No shell is involved.
  const child = spawnSync(command, commandArgs, { cwd: io.cwd, shell: false, timeout: timeout * 1000, maxBuffer: 64 * 1024 * 1024, windowsHide: true, env: io.env as NodeJS.ProcessEnv });
  const duration = Date.now() - started;
  if (child.error && errorCode(child.error) === 'ENOENT') throw new UsageError(`Command not found: ${command}`);
  const code = child.status;
  const timedOut = child.error !== undefined && errorCode(child.error) === 'ETIMEDOUT';
  const result: Result = code !== null && held.includes(code) ? 'held' : code !== null && failed.includes(code) ? 'failed' : 'inconclusive';
  const output = Buffer.concat([Buffer.from(`$ ${[command, ...commandArgs].join(' ')}\n`), child.stdout ?? Buffer.alloc(0), Buffer.from('\n--- stderr ---\n'), child.stderr ?? Buffer.alloc(0)]);
  const sha256 = createHash('sha256').update(output).digest('hex');
  const date = value(args, 'date') ?? new Date().toISOString().slice(0, 10);
  const id = value(args, 'id') ?? nextId(loaded.model, date);
  const base = loaded.lab.isDirectory ? loaded.lab.path : dirname(loaded.lab.path);
  const logPath = value(args, 'log') ? resolve(io.cwd, value(args, 'log') as string) : join(base, 'evidence', `${id}.log`);
  writeNew(logPath, relative(io.cwd, logPath), output.toString('utf8'), args.flags.has('force'));
  const logRef = relative(loaded.lab.isDirectory ? loaded.lab.path : io.cwd, logPath).replace(/\\/g, '/');
  const runArgs: ParsedArgs = { ...args, values: new Map(args.values) };
  runArgs.values.set('id', [id]);
  runArgs.values.set('date', [date]);
  const script = value(args, 'script') ?? [command, ...commandArgs].join(' ');
  io.stderr(`${result === 'held' ? '✓' : result === 'failed' ? '✗' : '?'} ${command} exited ${code ?? (timedOut ? 'by timeout' : 'by signal')} after ${duration} ms → ${result}\n`);
  writeRecord(runArgs, io, loaded, {
    result,
    evidence: [{ kind: 'log', ref: logRef, sha256 }],
    metrics: { exit_code: code ?? -1, duration_ms: duration },
    reproducibility: { level: 'automated', script, reruns: 1 },
    ...(timedOut ? { extraLimitations: [`Stopped by the ${timeout}s timeout`] } : {}),
  });
  return 0;
}

function cmdValidate(args: ParsedArgs, io: CliIO): number {
  const loaded = load(args, io);
  const m = loaded.model;
  for (const w of loaded.warnings) io.stderr(`! ${w}\n`);
  io.stdout(`OK  ${m.name}: ${loaded.lab.sources.length} file(s), ${m.environments.length} environment(s), ${m.dimensions.length} dimension(s), ${m.defenses.length} defense(s), ${m.experiments.length} experiment(s), ${m.claims.length} claim(s)\n`);
  return 0;
}

function cmdInit(args: ParsedArgs, io: CliIO): number {
  const dir = resolve(io.cwd, args.positional[0] ?? '.');
  const es = langOf(args, io) === 'es';
  const files: [string, string][] = es
    ? [[join(dir, 'laboratorio.yaml'), LAB_ES], [join(dir, 'experimentos', 'EXP-0001.yaml'), EXPERIMENT_ES]]
    : [[join(dir, 'lab.yaml'), LAB_EN], [join(dir, 'experiments', 'EXP-0001.yaml'), EXPERIMENT_EN]];
  for (const [path, content] of files) {
    const shown = relative(io.cwd, path).replace(/\\/g, '/');
    writeNew(path, shown, content, args.flags.has('force'));
    io.stdout(`${es ? 'creado' : 'created'} ${shown}\n`);
  }
  io.stdout(es ? `Siguiente: adversary-memory analyze ${relative(io.cwd, dir) || '.'} --lang es\n` : `Next: adversary-memory analyze ${relative(io.cwd, dir) || '.'}\n`);
  return 0;
}

function cmdExplain(args: ParsedArgs, io: CliIO): number {
  const l = langOf(args, io);
  const topic = args.positional[0];
  const t = (en: string, es: string): string => (l === 'es' ? es : en);
  if (topic === 'validity' || topic === 'validez' || topic === 'states' || topic === 'estados') {
    const lines = [
      t('How an experiment is judged against the present (first match wins):', 'Cómo se juzga un experimento contra el presente (gana la primera regla que aplica):'),
      t('  superseded    a newer experiment lists it under supersedes', '  reemplazado   un experimento más nuevo lo lista en reemplaza'),
      t('  invalidated   a declared invalidating change happened, or a checkable assumption is false', '  invalidado    ocurrió un cambio invalidante declarado, o un supuesto comprobable es falso'),
      t('  context lost  it recorded no snapshot of the environment', '  sin contexto  no registró el contexto del entorno'),
      t('  expired       older than valid_for (experiment, defense or policy)', '  vencido       más antiguo que su vigencia (experimento, defensa o política)'),
      t('  drifted       a recorded fact changed and nobody declared whether it matters', '  desviado      cambió un hecho registrado y nadie declaró si importa'),
      t('  valid         everything it recorded still holds', '  vigente       todo lo que registró se mantiene'),
      '',
      t('Confidence = status × age × reproducibility × evidence', 'Confianza = estado × antigüedad × reproducibilidad × evidencia'),
      `  ${STATUSES.map((s) => `${statusLabel(l, s)} ${STATUS_BASE[s]}`).join(' · ')}`,
      `  ${(Object.keys(REPRO_FACTOR) as ReproLevel[]).map((r) => `${r} ${REPRO_FACTOR[r]}`).join(' · ')}`,
      t('  age: up to −30% as the window ends · evidence: none 0.6, unhashed 0.9, hashed 1', '  antigüedad: hasta −30% al final de la vigencia · evidencia: ninguna 0.6, sin hash 0.9, con hash 1'),
      '',
      t('Map states:', 'Estados del mapa:'),
      ...CELL_STATES.map((s) => `  ${cellLabel(l, s)}`),
    ];
    io.stdout(`${lines.join('\n')}\n`);
    return 0;
  }
  if (topic) {
    const d = BUILT_IN_DETECTORS.find((x) => x.id === topic);
    if (!d) throw new UsageError(`Unknown detector "${topic}". Run "adversary-memory explain" for the list`);
    io.stdout(`${d.id} (${categoryLabel(l, d.category)})\n  ${d.summary[l]}\n`);
    return 0;
  }
  const lines = [t(`${BUILT_IN_DETECTORS.length} detectors:`, `${BUILT_IN_DETECTORS.length} detectores:`)];
  for (const d of BUILT_IN_DETECTORS) lines.push(`  ${d.id.padEnd(26)} ${categoryLabel(l, d.category).padEnd(17)} ${d.summary[l]}`);
  lines.push('', t('Also: adversary-memory explain validity', 'También: adversary-memory explain validity'));
  io.stdout(`${lines.join('\n')}\n`);
  return 0;
}

export async function run(argv: string[], io: CliIO): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (error) {
    io.stderr(`error: ${(error as Error).message}\n\n${usage()}`);
    return 2;
  }
  if (args.flags.has('version')) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (args.flags.has('help') || !args.command || args.command === 'help') {
    io.stdout(usage());
    return 0;
  }
  try {
    switch (args.command) {
      case 'analyze':
        return await cmdAnalyze(args, io);
      case 'map':
      case 'experiments':
      case 'lessons':
      case 'next':
        return await cmdSimple(args, io, args.command);
      case 'audit':
        return await cmdAudit(args, io);
      case 'reuse':
        return await cmdReuse(args, io);
      case 'impact':
        return await cmdImpact(args, io);
      case 'record':
        return cmdRecord(args, io);
      case 'run':
        return cmdRun(args, io);
      case 'validate':
        return cmdValidate(args, io);
      case 'init':
        return cmdInit(args, io);
      case 'explain':
        return cmdExplain(args, io);
      default:
        throw new UsageError(`Unknown command "${args.command}". Run adversary-memory --help`);
    }
  } catch (error) {
    if (error instanceof ModelError) {
      io.stderr(`The records cannot be read:\n${error.issues.map((i) => `  - ${i.line ? `line ${i.line}: ` : ''}${i.message}`).join('\n')}\n`);
      return 2;
    }
    if (error instanceof UsageError) {
      io.stderr(`error: ${error.message}\n`);
      return 2;
    }
    io.stderr(`error: ${(error as Error).message}\n`);
    return 2;
  }
}
