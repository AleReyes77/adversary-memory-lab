# Contributing to Adversary Memory Lab

Thanks for helping security teams stop reusing results outside the conditions they were proven in. Issues and pull
requests are welcome in English or Spanish.

## Before you start

1. **Sign the CLA.** On your first pull request a bot asks you to sign the [Contributor License Agreement](CLA.md)
   by posting a comment. Pull requests cannot be merged without it. The CLA keeps the open core and the commercial
   license compatible; you keep the copyright of your work.
2. **Sign your commits.** `main` only accepts signed commits. The simplest way is SSH signing:

   ```bash
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/id_ed25519.pub
   git config commit.gpgsign true
   ```

   Then add the same public key to GitHub as a **Signing key** (Settings → SSH and GPG keys).
3. **Never commit real lab records.** A real lab says where your defenses fail and under which conditions. Use
   fictional examples. `npm run scan:secrets` must pass.

## Development

```bash
npm ci
npm run build          # TypeScript project references → packages/*/dist
npm test               # node:test, no extra tools
npm run check          # build + type-check + tests + secret scan + open-core boundary (run before every push)
npm run demo           # analyze examples/checkout
npm run demo:es        # the Spanish example
```

## Guidelines

- The engine (`packages/core`) must stay **dependency-free** and must not use Node-only APIs: it also runs in
  browsers. File system, processes and plugins belong to `packages/cli`.
- **A result only speaks for the conditions it recorded.** Never let an experiment count for a value it did not
  write down, and never let a claim count as demonstrated for a combination no current experiment covers.
- **Failures are memory.** Outdated experiments do not back claims, but they still teach (`lessons`) and still
  steer the plan (`next`).
- **Every finding explains itself**: what was lost or overreached, why it matters and how to fix it.
- Finding ids (`detector:key`) are part of the public contract (teams use them in `accepted:`). Do not change them
  casually.
- New detectors need a test with a minimal lab that shows the problem — and one where it is quiet.
- User-facing text exists in English and Spanish, and so do record keys.

## Plugins

Rules specific to a domain, a regulation or a tool often belong in a plugin instead of the core. See
[docs/OPEN-CORE.md](docs/OPEN-CORE.md) and [examples/plugins/audit-grade.mjs](examples/plugins/audit-grade.mjs).
