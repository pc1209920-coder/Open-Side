## Summary of Changes
Briefly describe the protocol, CLI, sandbox, relay, gateway, or documentation changes in this PR.

## Engineering Invariants Checklist
- [ ] `npm run verify:deps` passes (`dependencies: {}` and `devDependencies: {}` remain empty)
- [ ] `npm run check` passes across `src/` and `bin/`
- [ ] `npm run test:types` passes (`types/index.d.ts` matches runtime exports)
- [ ] `npm test` and `npm run test:ci` pass with zero skipped or relaxed assertions
- [ ] Privacy Shield (`local`, `balanced`, `strict`) and zero-trust sandbox boundaries preserved
- [ ] Docs/specs (`README.md`, `CHANGELOG.md`, `docs/`) updated if user-facing behavior changed
