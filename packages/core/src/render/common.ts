// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

import { CELL_SYMBOL, WEAK_HELD_SYMBOL } from '../catalog.js';
import { combinations } from '../conditions.js';
import type { Cell, DefenseMap, Report, Severity, SourceRef } from '../types.js';

/** `████░░░░` for a value between 0 and 1. */
export function bar(value: number, width = 20): string {
  const full = Math.round(Math.max(0, Math.min(1, value)) * width);
  return '█'.repeat(full) + '░'.repeat(width - full);
}

/** Wraps prose to a width, indenting every line. */
export function wrap(text: string, width: number, indent = ''): string {
  const out: string[] = [];
  for (const paragraph of text.split('\n')) {
    let line = '';
    for (const word of paragraph.split(/\s+/).filter(Boolean)) {
      if (line && indent.length + line.length + 1 + word.length > width) {
        out.push(indent + line);
        line = word;
      } else line = line ? `${line} ${word}` : word;
    }
    out.push(indent + line);
  }
  return out.join('\n');
}

export const pad = (s: string, n: number): string => (s.length >= n ? s : s + ' '.repeat(n - s.length));
export const padStart = (s: string, n: number): string => (s.length >= n ? s : ' '.repeat(n - s.length) + s);

/** Escapes text for HTML (content and attribute values). */
export function esc(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** Escapes Markdown control characters so record text can never inject links, images or HTML. */
export function escMd(text: string): string {
  return text.replace(/[\\`*_[\]<>|~!#]/g, (c) => `\\${c}`).replace(/\r?\n/g, ' ');
}

export function location(ref: SourceRef | undefined): string {
  if (!ref) return '';
  return ref.line ? `${ref.file}:${ref.line}` : ref.file;
}

export function cellSymbol(cell: Cell, minConfidence: number): string {
  if (cell.state === 'held' && cell.confidence < minConfidence) return WEAK_HELD_SYMBOL;
  return CELL_SYMBOL[cell.state];
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];

/** A defense map laid out as a table: rows are the combinations of every dimension but the last, columns the last. */
export interface MatrixLayout {
  threat: string;
  rowDims: string[];
  colDim?: string;
  cols: string[];
  rows: { label: string; cells: Cell[] }[];
}

export function matrices(map: DefenseMap, report: Pick<Report, 'dimensions'>): MatrixLayout[] {
  const values = (d: string): string[] => report.dimensions.find((x) => x.id === d)?.values ?? [];
  const out: MatrixLayout[] = [];
  const rowDims = map.dims.slice(0, -1);
  const colDim = map.dims[map.dims.length - 1];
  const cols = colDim ? values(colDim) : [''];
  for (const threat of map.threats) {
    const index = new Map(map.cells.filter((c) => c.threat === threat).map((c) => [c.values.join('\u0000'), c]));
    const rows: MatrixLayout['rows'] = [];
    for (const prefix of combinations(rowDims.map(values))) {
      const cells: Cell[] = [];
      for (const col of cols) {
        const key = (colDim ? [...prefix, col] : prefix).join('\u0000');
        const cell = index.get(key);
        if (cell) cells.push(cell);
      }
      rows.push({ label: rowDims.map((d, i) => `${d}=${prefix[i]}`).join(', '), cells });
    }
    out.push({ threat, rowDims, ...(colDim ? { colDim } : {}), cols, rows });
  }
  return out;
}
