// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

export interface ParsedArgs {
  command: string | undefined;
  positional: string[];
  /** Options after `--` (the command `run` executes). */
  rest: string[];
  values: Map<string, string[]>;
  flags: Set<string>;
}

const VALUE_FLAGS = new Set([
  'format',
  'out',
  'lang',
  'fail-on',
  'only',
  'plugin',
  'limit',
  'width',
  'as-of',
  'env',
  'set',
  'defense',
  'result',
  'id',
  'threat',
  'technique',
  'condition',
  'title',
  'by',
  'evidence',
  'limitation',
  'assumption',
  'script',
  'date',
  'timeout',
  'held-exit',
  'failed-exit',
  'metric',
  'input',
  'log',
]);
const BOOLEAN_FLAGS = new Set(['no-color', 'color', 'verbose', 'all', 'help', 'version', 'force', 'quiet', 'strict']);
const SHORT: Record<string, string> = { h: 'help', v: 'version', o: 'out', f: 'format', l: 'lang', e: 'env', d: 'defense', c: 'condition', s: 'set' };

export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

export function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = { command: undefined, positional: [], rest: [], values: new Map(), flags: new Set() };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--') {
      out.rest.push(...argv.slice(i + 1));
      break;
    }
    let name: string | undefined;
    let inline: string | undefined;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      name = eq > 0 ? arg.slice(2, eq) : arg.slice(2);
      inline = eq > 0 ? arg.slice(eq + 1) : undefined;
    } else if (/^-[a-zA-Z]$/.test(arg)) {
      name = SHORT[arg.slice(1)];
      if (!name) throw new UsageError(`Unknown option ${arg}`);
    }
    if (name === undefined) {
      if (out.command === undefined) out.command = arg;
      else out.positional.push(arg);
      continue;
    }
    if (VALUE_FLAGS.has(name)) {
      const value = inline ?? argv[++i];
      if (value === undefined || (inline === undefined && value.startsWith('--'))) throw new UsageError(`Option --${name} needs a value`);
      out.values.set(name, [...(out.values.get(name) ?? []), value]);
    } else if (BOOLEAN_FLAGS.has(name)) {
      if (inline !== undefined) throw new UsageError(`Option --${name} does not take a value`);
      out.flags.add(name);
    } else {
      throw new UsageError(`Unknown option --${name}`);
    }
  }
  return out;
}

export function value(args: ParsedArgs, name: string): string | undefined {
  const list = args.values.get(name);
  return list ? list[list.length - 1] : undefined;
}

/** Every value given for a repeatable option, also comma separated. */
export function values(args: ParsedArgs, name: string): string[] {
  return (args.values.get(name) ?? []).flatMap((v) => v.split(',')).map((v) => v.trim()).filter(Boolean);
}

/** Every value given for a repeatable option, as written (prose may contain commas). */
export function rawValues(args: ParsedArgs, name: string): string[] {
  return (args.values.get(name) ?? []).map((v) => v.trim()).filter(Boolean);
}

/** `key=value` pairs (`--set edge-waf.version=5.0.0`, `--condition channel=http2`). */
export function pairs(args: ParsedArgs, name: string): [string, string][] {
  return (args.values.get(name) ?? []).map((v) => {
    const eq = v.indexOf('=');
    if (eq <= 0) throw new UsageError(`--${name} expects key=value, got "${v}"`);
    return [v.slice(0, eq).trim(), v.slice(eq + 1).trim()];
  });
}
