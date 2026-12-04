# Record format

A **lab** is a memory of security experiments. It can be one YAML/JSON file or a folder: every `.yaml`, `.yml` and
`.json` file inside it (sub-folders included, symbolic links never followed) is read and merged; `lab.yaml` /
`laboratorio.yaml` is read first. The usual layout is one lab file plus one file per experiment:

```
security/lab/
  lab.yaml                 # environments, dimensions, defenses, claims
  experiments/
    EXP-2026-014.yaml      # one experiment = one file: memory grows by adding files
    EXP-2026-031.yaml
  evidence/                # logs written by `adversary-memory run` (not read as records)
```

Keys can be written in English or Spanish (`experiments` / `experimentos`, `snapshot` / `contexto`,
`invalidated_by` / `invalida_si`…). Unknown fields are ignored with a warning and a "did you mean". Every problem is
reported with its file and line.

## Lab

```yaml
lab:
  name: Checkout platform — adversary memory
  as_of: 2026-12-03          # optional reference date (default: today, or --as-of)
  policy:
    valid_for: 180d          # default validity window: 180d, 26w, 6m, 1y or a number of days
    min_confidence: 0.5      # a claim backed only by weaker evidence is "weakly supported"
```

## Environments — the present

Results are judged against the environment marked `current` (or the first one). Facts are any nested values;
they are flattened to dotted paths (`edge-waf.config.ruleset`). **Quote versions** (`"4.10"`), otherwise YAML
reads 4.10 as the number 4.1 (the reader warns about it).

```yaml
environments:
  - id: production
    current: true
    facts:
      edge-waf: { version: "5.0.0", config: { mode: block, ruleset: crs-4.0, paranoia: 2 } }
      network: { origin_public: false }
  - id: staging
    facts: { … }
```

A single environment can also be written as `current: { …facts… }`.

## Dimensions — conditions that change how a defense behaves

```yaml
dimensions:
  encoding: [plain, url, double-url, unicode]      # short form
  - id: channel                                    # or the long form, in a list
    name: Protocol
    values: [http1, http2]
```

A dimension used in records but never declared is created from the values used, with a warning.

## Defenses

| Field | Meaning |
| --- | --- |
| `id`, `name` | Identity. |
| `component` | Fact prefix of what implements the defense (`edge-waf`). Its `version` is expected in every snapshot. |
| `protects` | What it protects (informational). |
| `criticality` | `critical`, `high`, `medium` (default) or `low`. Weighs findings, scores and the plan. |
| `threats` | Threat classes it is meant to stop. |
| `dimensions` | Dimensions that matter for it. Default: those its experiments and claims use. |
| `depends_on` | Other fact prefixes it depends on (parsers, runtimes, upstream services). Captured by `record`. |
| `invalidated_by` | Changes that invalidate **every** experiment of the defense (see below). |
| `valid_for` | Validity window for its experiments. |
| `owner`, `notes` | Informational. |

## Experiments — a result and the exact conditions it was obtained under

| Field | Meaning |
| --- | --- |
| `id` | Unique across the lab. |
| `title`, `by`, `notes` | Informational. |
| `defense` | The defense evaluated. |
| `date` | `YYYY-MM-DD`. Age and expiry are counted from it. |
| `environment` | Where it ran (informational: the `snapshot` is what gets compared). |
| `threat`, `technique` | What was simulated (a MITRE ATT&CK id fits well in `technique`). |
| `conditions` | Values per dimension. A list (`[plain, url]`) means the experiment covered each value. `all` means every value. A dimension not written down is a condition the experiment cannot vouch for. |
| `result` | `held`, `failed`, `partial` or `inconclusive` (also `blocked`, `detected`, `bypassed`, `resistió`, `falló`…). |
| `cases` | Several results in one run: `- { encoding: unicode, result: failed }`. Case conditions extend the experiment's. The experiment result is derived when not given. |
| `snapshot` | The environment facts when it ran — the context that makes the result judgeable later. |
| `inputs` | Input data: `{ dataset, size, seed, sha256, description }`. |
| `assumptions` | Prose, or checkable: `{ text, fact, expect }` where `expect` is a value or `{ not | in | min | max: … }`. A checkable assumption that is false today invalidates the result. |
| `metrics` | Numbers: attempts, blocked, detected, bypassed… |
| `evidence` | `{ kind, ref, sha256, date }` or a plain reference. |
| `limitations` | What it did not cover. |
| `reproducibility` | `{ level: automated | scripted | documented | manual | anecdotal, script, reruns, consistent }`. |
| `invalidated_by` | Changes that would make this conclusion false (merged with the defense's). |
| `valid_for`, `valid_until` | Its own validity window. |
| `supersedes` | Ids of experiments this one replaces (a botched run, a corrected record). |

### Invalidating changes

```yaml
invalidated_by:
  - edge-waf.version@minor          # 5.0.x → 5.1 invalidates; a patch release does not
  - edge-waf.config.ruleset         # any change
  - edge-waf.config.*               # any change under the prefix, including new keys
  - { fact: edge-waf.config.paranoia, when: decrease, reason: a lower level disables rules }
```

Rules: `any` (default), `major`, `minor`, `patch`, `increase`, `decrease`, `removed` (also in Spanish: `mayor`,
`menor`, `parche`, `aumento`/`sube`, `disminucion`/`baja`, `eliminado`). Versions and numbers are compared by value.

## Claims — what people say and reuse

```yaml
claims:
  - id: waf-blocks-sqli
    text: The WAF blocks SQL injection against checkout
    defense: waf-sqli
    threats: [sqli]                    # default: every threat of the defense
    scope: { channel: http1 }          # a dimension not restricted means EVERY value of it
    used_in: [PCI DSS 2026 assessment] # where it is being reused
```

## Accepted findings

```yaml
accepted:
  - { finding: "no-inputs:", reason: inputs live in the test repository, until: 2027-03-01 }
  - { finding: "weak-reproducibility:EXP-2026-004", reason: vendor test, kept for history }
```

`finding` is a finding id or a prefix ending in `:`. Accepted findings stay visible (with `--verbose`) but do not
count and never fail a build.
