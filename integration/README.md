# Orchestrator integration handover

This directory retains the native WIP integration separately from the standalone
engine. Nothing here was deployed or tested during separation.

`ORCHESTRATOR-BASE.json` identifies the exact Orchestrator commit against which
`orchestrator-native.patch` was verified. The patch contains only the native
changes to these existing files:

- `server.py`: native imports, typed dispatch/fence hooks and administrator API
  endpoints for the native approval/controller/reconciliation contracts.
- `storage_backend.py`: atomic file/document updates used by the native ledger.
- `tests/test_storage_backend.py`: the corresponding original storage tests.
- `README.md` and `CHANGELOG.md`: the original native WIP descriptions.

Unrelated pipeline authentication, PE password verification, registration-error
reporting, media and dashboard changes are excluded. The original source
repository retains those changes unchanged.

## Preserved tests

`orchestrator-tests/tests` preserves the original 17 native test modules,
10 fixture-helper modules and synthetic certificate fixture without rewriting
their imports or assertions. They depend on the recorded Orchestrator base's
`tests/conftest.py`, `tests/test_api.py`, `server.py` and supporting application
modules. Those generic files have not been copied here as a second application.

When explicitly authorised for integration testing in the future:

1. Prepare a clean, disposable Orchestrator checkout at the recorded base commit.
   Do not use a production or currently running local application checkout.
2. Check and apply `orchestrator-native.patch` to that disposable checkout.
3. Copy the native project's root `deployment_*.py`, `storage_backend.py`,
   `docs/deployment`, `schemas/deployment` and `examples/deployment` into the
   matching relative paths there.
4. Overlay `orchestrator-tests/tests` onto that disposable checkout's `tests`
   directory, retaining the base's generic helpers and fixtures.
5. Review the dependency and test-data isolation settings before running anything.
   Do not attach real credentials, production volumes or live provider adapters.

This sequence is documented for future work and was not executed. Only patch
application against copied files and static syntax parsing were performed.
Rebasing this integration onto newer Orchestrator releases remains a separate
reviewed task; the WIP has not been silently rebased to stable v1.8.5.
