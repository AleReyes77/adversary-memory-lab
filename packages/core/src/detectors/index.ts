// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Alejandro Reyes. Part of Adversary Memory Lab.

import type { Detector } from '../types.js';
import { JUDGEMENT_DETECTORS } from './judgement.js';
import { RECORD_DETECTORS } from './records.js';

/** Every built-in detector, in report order. Ids are part of the public contract (`accepted:` uses them). */
export const BUILT_IN_DETECTORS: Detector[] = [...RECORD_DETECTORS, ...JUDGEMENT_DETECTORS];
