# React + TypeScript + Vite

Standalone MCP audit validation and synthetic dry-run tooling lives in
[`mcp-siem-bundle/`](mcp-siem-bundle/README.md). It does not deploy or archive to AWS
unless explicitly configured and executed.
PQC evidence policy gates and the dry-run-first evidence collector are in
[`compliance/`](compliance/README.md) and [`run_pqc_finalize.zsh`](run_pqc_finalize.zsh).
The local-only, dry-run-first vault inventory installer is in
[`vault_pipeline/`](vault_pipeline/README.md). It verifies source bytes without
uploading evidence or automatically generating legal certifications.

This template provides a minimal setup to get React working in Vite with HMR and some Oxlint rules.

Use Node.js 20.19 or later within the 20.x series, or 22.12 or later.
The preview deployment command checks the resolved AWS identity's account and
commercial partition before deploying. The production helper requires the
`lint`, `test`, and `build` npm scripts on both branches and stops if any are missing.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the Oxlint configuration

If you are developing a production application, we recommend enabling type-aware lint rules by installing `tsrs` and editing `.oxlintrc.json`:

```json
{
  "$schema": "./node_modules/oxlint/configuration_schema.json",
  "plugins": ["react", "typescript", "oxc"],
  "options": {
    "typeAware": true
  },
  "rules": {
    "react/rules-of-hooks": "error",
    "react/only-export-components": ["warn", { "allowConstantExport": true }]
  }
}
```

See the [Oxlint rules documentation](https://oxc.rs/docs/guide/usage/linter/rules) for the full list of rules and categories.
