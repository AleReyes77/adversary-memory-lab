# Licensing

Adversary Memory Lab follows an **open core** model.

| Part | Where | License |
| --- | --- | --- |
| Record format and reader, validity engine, condition map, claim audit, reuse and impact checks, lessons, experiment planner, 32 detectors, renderers, CLI (including `record` and `run`), examples (this repository) | Public | [AGPL-3.0-or-later](LICENSE) |
| Premium plugins (importers from attack-simulation platforms, scanners and CI test results; continuous environment snapshots from infrastructure APIs; team memory with history, dashboards and alerts when a change invalidates a claim; hosted service) | Private repository | Commercial, all rights reserved |
| Name and logo "Adversary Memory Lab" | — | Not licensed, see [TRADEMARKS.md](TRADEMARKS.md) |

## What the AGPL means for you

- **Evaluate, learn, use internally, run it in your CI:** allowed, free of charge.
- **Modify it:** allowed. If you distribute your modified version, or **let people use it over a network**
  (for example as a hosted security-validation service), you must publish the full source code of your version
  under the AGPL.
- **Sell it as a closed product or a competing SaaS without publishing your changes:** not allowed under the AGPL.
  You need a commercial license.

## Commercial license

A commercial license removes the AGPL obligations (closed-source embedding, private SaaS, OEM) and gives access to
the premium plugins. To ask for one, open a
[licensing request](https://github.com/AleReyes77/adversary-memory-lab/issues/new?template=licensing.yml).
Do not put personal or company data in the public issue; the conversation continues privately.

Dual licensing is possible because every contributor signs the [Contributor License Agreement](CLA.md).

## Third-party code

Adversary Memory Lab has **zero runtime dependencies** (it reads YAML with its own parser). Development tools
(TypeScript, Node.js type definitions) are used only to build and are not distributed with the program.
