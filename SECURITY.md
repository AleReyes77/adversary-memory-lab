# Security policy

## Reporting a vulnerability

**Do not open a public issue for security problems.** Use GitHub's private reporting:
[Report a vulnerability](https://github.com/AleReyes77/adversary-memory-lab/security/advisories/new).

Include the affected version, steps to reproduce and the expected impact. You will get a first answer within
5 working days. Fixes are released as soon as possible and credited to the reporter unless you prefer otherwise.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | ✅ |

## Your lab is sensitive

A lab records **where your defenses failed and under which exact conditions**: which encodings bypass the WAF,
which configuration disables a detection, which assumption no longer holds. That is a map for an attacker. Keep
real labs in private repositories; `adversary-memory-report.*`, `*.sarif`, `reports/`, `labs/` and `runs/` are
git-ignored here so they are not committed by accident.

## Threat model

Adversary Memory Lab reads **records written by people and tools** — sometimes merged from other teams, vendors or
pentest reports — and turns them into reports other people open. A record file is treated as untrusted input.

| Risk | Protection |
| --- | --- |
| A record injects markup or script into the HTML report | Every string is HTML-escaped; the report contains no `<script>` at all and declares `Content-Security-Policy: default-src 'none'`. A test feeds `<script>`, `onerror=` and `onload=` payloads through names, claims, facts and limitations on every build. |
| A record injects escape sequences into the terminal | Control characters (C0/C1, including ESC) are stripped from every string when the records are read. |
| A record injects links or markup into Markdown (PR comments) | Markdown control characters are escaped. |
| A crafted YAML file exhausts memory or the CPU | The reader is bounded (file size, nesting depth, number of values, files per lab, experiments, cases, facts and condition combinations per defense); anchors and aliases — the usual "billion laughs" vector — are not supported. |
| Prototype pollution through keys such as `__proto__` | Those keys are rejected by the YAML reader; records are normalized into fresh objects and unknown fields are ignored with a warning. |
| A lab folder pulls in files from elsewhere | Symbolic links are never followed when a lab folder is read; each file is size-checked and read through one descriptor. |
| A report overwrites a record | `--out` refuses to write onto any file of the analyzed lab; `record`, `run` and `init` never overwrite without `--force`; files are created atomically. |
| `run` executes something from a record | It never does. `run` only executes the command the user types after `--`, without a shell; the records are data. Its output is stored as evidence with its SHA-256. |
| Plugins | Plugins are code and run with your permissions. Only load plugins you trust; a detector that throws or returns malformed findings never breaks an analysis. |

The engine never opens network connections and has zero runtime dependencies.

## How the repository protects itself

- **No secrets in the repository.** `npm run scan:secrets` runs locally and in CI; TruffleHog scans every push and
  the full history; GitHub secret scanning with push protection is enabled.
- **Open-core boundary.** `npm run scan:open-core` fails if private or premium code is tracked here.
- **Dependencies:** zero runtime dependencies; Dependabot keeps development tools and GitHub Actions up to date.
- **Static analysis:** CodeQL (`security-extended`) runs on every push, every pull request and weekly.
- **Pinned actions:** every GitHub Action is pinned to a full commit SHA; workflows use least-privilege permissions.
- **Signed commits:** commits on `main` are cryptographically signed and show as Verified; force-pushes and branch
  deletion are blocked.
