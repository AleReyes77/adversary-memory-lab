// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

/**
 * Reads a lab from a file or a folder. In a folder every `.yaml`, `.yml` and `.json` file is part of the
 * memory (sub-folders included); `lab.*` / `laboratorio.*` files are read first. Symbolic links are skipped so a
 * lab can never pull in files from outside its folder, and each file is size-checked and read through one
 * descriptor.
 */
import { closeSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { MODEL_LIMITS, type Source, YAML_LIMITS } from '@adversary-memory/core';
import { UsageError } from './args.js';

const RECORD = /\.(ya?ml|json)$/i;
const SKIP_DIRS = new Set(['node_modules', 'dist', 'evidence', 'runs', 'reports']);

const errorCode = (error: unknown): string | undefined => (error as NodeJS.ErrnoException | undefined)?.code;

function readOne(full: string, display: string): Source {
  let fd: number;
  try {
    fd = openSync(full, 'r');
  } catch (error) {
    throw new UsageError(errorCode(error) === 'ENOENT' ? `File not found: ${display}` : `Cannot read ${display}: ${(error as Error).message}`);
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new UsageError(`Not a file: ${display}`);
    if (stat.size > YAML_LIMITS.chars * 4) throw new UsageError(`File too large: ${display}`);
    return { file: display, text: readFileSync(fd, 'utf8') };
  } finally {
    closeSync(fd);
  }
}

function walk(dir: string, out: string[], depth: number): void {
  if (depth > 8) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(full, out, depth + 1);
    } else if (entry.isFile() && RECORD.test(entry.name)) {
      out.push(full);
      if (out.length > MODEL_LIMITS.files) throw new UsageError(`Too many files in the lab (limit ${MODEL_LIMITS.files})`);
    }
  }
}

export interface LabLocation {
  /** Absolute path of the lab (file or folder). */
  path: string;
  isDirectory: boolean;
  sources: Source[];
}

export function readLab(path: string, cwd: string): LabLocation {
  const full = resolve(cwd, path);
  let isDirectory: boolean;
  try {
    const st = lstatSync(full);
    if (st.isSymbolicLink()) throw new UsageError(`Refusing to follow a symbolic link: ${path}`);
    isDirectory = st.isDirectory();
  } catch (error) {
    if (error instanceof UsageError) throw error;
    throw new UsageError(errorCode(error) === 'ENOENT' ? `Not found: ${path}` : `Cannot read ${path}: ${(error as Error).message}`);
  }
  const display = (p: string): string => relative(cwd, p).replace(/\\/g, '/') || p;
  if (!isDirectory) return { path: full, isDirectory, sources: [readOne(full, display(full))] };
  const files: string[] = [];
  walk(full, files, 0);
  if (files.length === 0) throw new UsageError(`No .yaml, .yml or .json files in ${path}`);
  const rank = (f: string): number => (/(^|[\\/])(lab|laboratorio)\.(ya?ml|json)$/i.test(f) ? 0 : 1);
  files.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  return { path: full, isDirectory, sources: files.map((f) => readOne(f, display(f))) };
}
