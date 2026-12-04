# Open core and plugins

Adversary Memory Lab splits into two layers:

| Layer | Contents | Distribution |
| --- | --- | --- |
| **Open core** (this repository) | Record format and reader, validity engine, condition map, claim audit, reuse and impact checks, lessons, experiment planner, 32 detectors, renderers, CLI with `record` and `run`, plugin interface | Public, AGPL-3.0-or-later |
| **Premium** | Importers that turn results of attack-simulation platforms, vulnerability scanners and CI security tests into records; continuous environment snapshots from cloud, Kubernetes and configuration-management APIs; team memory with history, dashboards and alerts when a change invalidates a claim in use; hosted service | Private repository, commercial license |

Two mechanisms keep the valuable parts private without crippling the open version:

1. **Plugins.** Premium detectors implement the same `AdversaryMemoryPlugin` interface as community plugins. They
   are installed privately (a private npm package or a local folder) and loaded with `--plugin` or
   `ADVERSARY_MEMORY_PLUGINS`.
2. **Server-side processing.** A hosted deployment runs the engine and the premium plugins on its own servers;
   clients only ever receive reports, never plugin code.

## Plugin interface

```js
// my-plugin.mjs
export default {
  name: 'my-plugin',
  version: '1.0.0',
  tier: 'community', // or 'premium'
  detectors: [
    {
      id: 'my-detector',
      category: 'claims', // context | conditions | evidence | reproducibility | validity | claims | coverage | learning
      summary: { en: 'One line in English.', es: 'Una línea en español.' },
      detect(ctx) {
        // ctx.model, ctx.environment, ctx.validity (Map id → ExperimentValidity), ctx.maps (Map defense → DefenseMap),
        // ctx.claims (ClaimAudit[]), ctx.lessons, ctx.defense(id), ctx.experiment(id), ctx.t(en, es), ctx.lang, ctx.asOf
        return [
          {
            key: 'unique-inside-this-detector',
            severity: 'medium', // critical | high | medium | low
            title: ctx.t('…', '…'),
            explanation: ctx.t('…', '…'),
            suggestion: ctx.t('…', '…'),
            defense: 'waf-sqli',
            experiment: 'EXP-2026-014',
            claim: 'waf-blocks-sqli',
            locations: [/* SourceRef from the records, e.g. experiment.ref */],
          },
        ];
      },
    },
  ],
  transformReport(report, ctx) {
    return report; // enrich or reshape the final report
  },
};
```

A detector that throws, or returns malformed findings, never breaks an analysis: the problem is recorded in
`report.warnings`. See [examples/plugins/audit-grade.mjs](../examples/plugins/audit-grade.mjs).

## Loading plugins

```bash
adversary-memory analyze lab/ --plugin ./examples/plugins/audit-grade.mjs
adversary-memory analyze lab/ --plugin @my-company/adversary-memory-premium
ADVERSARY_MEMORY_PLUGINS=./a.mjs,./b.mjs adversary-memory analyze lab/
```

A plugin is code that runs with your permissions: only load plugins you trust.

## Keeping the private repository separate

- Private plugins live in their own repository; `plugins-private/` and `premium/` are git-ignored here as a safety
  net, and `npm run scan:open-core` (part of `npm run check` and CI) fails if such code — or a plugin marked
  `tier: 'premium'` copied into the open core — is ever tracked here.
- Never copy premium code into this repository: anything pushed here is public and AGPL-licensed.
- Premium code depends on `@adversary-memory/core` only through its public types and plugin interface.
