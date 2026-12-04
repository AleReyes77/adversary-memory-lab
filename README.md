<p align="center"><img src="docs/assets/logo.svg" width="96" height="96" alt="Adversary Memory Lab logo"></p>

<h1 align="center">Adversary Memory Lab</h1>

<p align="center"><b>A memory of security experiments that remembers the exact conditions under which a defense held or failed —<br>and stops a result from being reused outside them.</b></p>

<p align="center">
  <a href="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/ci.yml"><img src="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/codeql.yml"><img src="https://github.com/AleReyes77/adversary-memory-lab/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="License: AGPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/node-%3E%3D22.18-3c873a" alt="Node >= 22.18">
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-success" alt="Zero runtime dependencies">
</p>

<p align="center"><a href="README.es.md">Leer en español</a></p>

---

A security test produces a result: **passed**. Months later someone reuses it — in a PCI report, a release sign-off,
a board update — believing it still holds. But the result has lost its context: the WAF was upgraded, the ruleset
changed, the test only used HTTP/1.1, the load balancer now trusts any `X-Forwarded-For`, the payloads never included
Unicode encoding.

Adversary Memory Lab keeps **the conditions together with the result** and judges every past result against the
present. It builds a map of knowledge per defense:

> *This defense held under these conditions, failed under these others, and has never been evaluated under these.*

It is not a database of tests. It is a **memory of validity**: it tells you when a conclusion is being reused
outside the conditions where it was demonstrated.

![Adversary Memory Lab HTML report](docs/assets/report.png)

## What it does

| | |
| --- | --- |
| **Records the full context** | Each experiment stores the defense and its version (a snapshot of environment facts), the test conditions, the input data, checkable assumptions, metrics, evidence with SHA-256, limitations, reproducibility and **the changes that would invalidate it**. |
| **Judges every result against the present** | `valid`, `drifted` (something changed and nobody said whether it matters), `expired`, `invalidated` (a declared change happened or an assumption is false now), `context lost` or `superseded` — with a transparent confidence. |
| **Maps conditions** | For every defense, every combination of conditions: held, failed, contradictory, held once (no longer valid), never tested — plus pairwise coverage. |
| **Audits claims** | "The WAF blocks SQL injection" speaks about *every* encoding and protocol. The audit says exactly which combinations are demonstrated today, which never were, which tests stopped counting and where the claim is being reused. |
| **Answers before you reuse** | `reuse EXP-031 --env staging` → *not reusable: ruleset crs-4.0 → crs-4.1 (declared invalidator)*, plus the exact envelope it was demonstrated in. |
| **Answers before you change** | `impact --set edge-waf.version=5.1.0` → which experiments and claims the upgrade invalidates, and what to re-run after it. |
| **Learns how defenses fail** | Failure conditions, interactions between two conditions, environment facts failures concentrate on, regressions and fixes between versions, hidden variables behind contradictory results. |
| **Plans the next experiments** | Re-runs that restore claims first, then a pairwise test plan steered toward the conditions where the defense already broke. |
| **Grows the memory safely** | `record` writes a new experiment with the environment captured automatically; `run` executes *your* test command, maps its exit code to a result and stores its output as hashed evidence. |

## Quick start

```bash
git clone https://github.com/AleReyes77/adversary-memory-lab.git
cd adversary-memory-lab
npm ci && npm run build

node packages/cli/dist/main.js analyze examples/checkout            # the full report
node packages/cli/dist/main.js analyze examples/checkout --out report.html
node packages/cli/dist/main.js analyze examples/edr-laboratorio.yaml --lang es
```

Link the command once with `npm link -w packages/cli` to use `adversary-memory` (or the short `aml`) anywhere.

### What the example says

```
3 of 4 claims go beyond what is demonstrated today (2 of them reused in reports or sign-offs); 1 contradicted
by current failures. Only 4 of 11 experiments are still valid in “Production” (4 invalidated, 1 expired, 1
drifted and 1 without context).

OVERREACHING  “The WAF blocks SQL injection against checkout”  [waf-blocks-sqli]
  ████████░░░░░░░░░░░░ 38% demonstrated (3/8) · reused in: PCI DSS 2026 assessment, Q4 board security update
    · Never demonstrated with encoding=double-url | unicode.
    · Never demonstrated together: encoding=url + channel=http2.
    · EXP-2026-031 no longer counts: Invalidated: edge-waf.version 4.3.0 → 5.0.0 and edge-waf.config.ruleset
      crs-3.3 → crs-4.0.

Edge WAF — SQL injection rules (waf-sqli · critical)  coverage 38% · pairwise coverage 3/8
                       channel →
                       http1 http2
  encoding=plain           ●     ●
  encoding=url             ●     ·
  encoding=double-url      ○     ·
  encoding=unicode         ○     ·
```

## Commands

| Command | Question it answers |
| --- | --- |
| `analyze <lab>` | Everything: claims, condition map, experiments, lessons, next experiments, findings. |
| `map <lab> [--defense id]` | Where did each defense hold, fail, or never get tested — judged against today? |
| `audit <lab>` | Is every claim demonstrated under the conditions it speaks about? (exit 1 if not; CI gate) |
| `experiments <lab>` | Which results still count, and why not? |
| `reuse <lab> <experiment\|claim>` | Can I reuse this result there (`--env`, `--set fact=value`)? Under which conditions was it demonstrated? |
| `impact <lab> --set fact=value` | What would this change invalidate? What must be re-run after it? |
| `lessons <lab>` | How do these defenses fail? |
| `next <lab>` | What should we test next? |
| `record <lab> --defense … --result …` | Write a new experiment with its context captured. |
| `run <lab> --defense … -- <command>` | Run my test, record the result and keep its output as evidence. |
| `init`, `validate`, `explain` | Starter lab, check records, explain detectors and validity rules. |

Common options: `--env`, `--set fact=value`, `--as-of`, `--lang en|es`, `--format text|md|json|html|sarif`,
`--out`, `--fail-on`, `--plugin`, `--verbose`. Exit codes: `0` ok · `1` threshold reached, claim not demonstrated or
result not reusable · `2` usage or record error.

## A record

```yaml
id: EXP-2026-031
defense: waf-sqli
date: 2026-05-20
threat: sqli
technique: T1190
conditions: { encoding: [double-url, unicode], channel: http1 }   # what it can vouch for — nothing else
result: held
metrics: { attempts: 240, blocked: 240 }
snapshot:                                                          # the context that makes it judgeable later
  edge-waf: { version: "4.3.0", config: { mode: block, ruleset: crs-3.3, paranoia: 2 } }
inputs: { dataset: sqlmap-tampers-2026q1, size: 240 }
assumptions:
  - { text: Requests reach checkout only through the WAF, fact: network.origin_public, expect: false }
evidence:
  - { kind: report, ref: reports/exp-2026-031.html, sha256: d17a305b… }
limitations: [GET parameters only, HTTP/1.1 only]
reproducibility: { level: scripted, script: redteam/waf/sqlmap-tampers.sh, reruns: 3, consistent: true }
invalidated_by: [edge-waf.version@minor, edge-waf.config.ruleset]  # what would make this conclusion false
```

A lab is one file or a folder (one file per experiment), in English or Spanish keys. See
[docs/RECORD-FORMAT.md](docs/RECORD-FORMAT.md), the rules behind every number in [docs/VALIDITY.md](docs/VALIDITY.md),
the 32 detectors in [docs/DETECTORS.md](docs/DETECTORS.md) and the design in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## In CI

Keep the lab next to the code (`security/lab/`). On every pull request that adds an experiment or changes an
environment fact, `audit` fails if a claim is no longer demonstrated, and the SARIF report shows the findings next
to the record files. A weekly schedule catches results that simply expired. See
[examples/ci/adversary-memory.yml](examples/ci/adversary-memory.yml) — this repository runs the same gate on
[examples/healthy.yaml](examples/healthy.yaml).

## Security

Lab records say where your defenses fail and under which conditions: keep real labs private. Records are treated
as untrusted input (escaped HTML and Markdown, a script-free report with a strict CSP, control characters stripped,
a bounded YAML reader without anchors, symbolic links never followed). `run` only executes the command you type
after `--`, without a shell. Details and the threat model: [SECURITY.md](SECURITY.md).

## Open core and license

The engine, the CLI and the 32 detectors are open source under **AGPL-3.0-or-later**. Importers from
attack-simulation platforms and scanners, continuous environment snapshots and team memory are premium plugins
([docs/OPEN-CORE.md](docs/OPEN-CORE.md)). Commercial licenses: [LICENSING.md](LICENSING.md). Contributions need the
[CLA](CLA.md) and signed commits ([CONTRIBUTING.md](CONTRIBUTING.md)). "Adversary Memory Lab" is a trademark
([TRADEMARKS.md](TRADEMARKS.md)).

<p align="center"><i>A result without its conditions is a rumor.</i></p>
