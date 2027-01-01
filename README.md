# ZTF Native Deployment (WIP)

Independent project for the native deployment engine intended to replace the
external ZeroTouch Framework execution dependency in ZTF-Orchestrator.

**Status: work in progress. Not ready for testing, deployment or production use.**

This project was separated without executing the WIP, changing its contracts,
installing dependencies or touching any running appliance. It is not a second
Orchestrator console, a release, a supported replacement runtime or a complete
framework-free deployment implementation.

## Project boundary

- The root `deployment_*.py` modules own deployment intent, frozen-plan approval,
  typed dispatch, durable control, target locking, reconciliation and the staged
  verification contracts.
- `storage_backend.py` preserves the storage implementation and atomic update
  primitive used by the WIP. PostgreSQL support retains its existing optional
  driver requirement; no new dependency was installed during separation.
- `schemas/deployment` and `examples/deployment` retain the intent/graph schema
  and anonymised example. `docs/deployment` retains the design notes unchanged.
- `integration` contains the separate Orchestrator API/dispatch integration patch
  and the original native tests/fixtures. Those tests still depend on the
  Orchestrator test harness; they are not claimed to be a standalone passing suite.
- The existing Orchestrator remains responsible for its console, users, workflows,
  pipelines, approval policies and recovery history. A future adapter must bind
  those controls explicitly rather than create a parallel approval system.

The engine modules currently import Python standard-library facilities and the
storage module. The dispatch bridge still refers to existing Orchestrator
handlers. Live runtime/read-back providers remain uninstalled or gated as
documented. Separation does not make the legacy framework dependency disappear
from an installed Orchestrator.

## Retained WIP scope

The design notes cover intent/graph admission, approval binding, dispatch,
controller state, locks/fences, reconciliation, formation, credential lifecycle,
core and network baselines, monitoring, identity/security, certificates,
hardware/OOB evidence, Prism Central registration, lifecycle readiness and
workload standards. Manual/blocked controls remain restricted. Infrastructure
recovery does not establish workload or application restoration.

Start with [the design contract](docs/deployment/intent-v1.md),
[the controller](docs/deployment/controller-v1.md) and
[the integration handover](integration/README.md).

Older version/date markers in the original notes are retained as WIP provenance.
They are not current Orchestrator release status or evidence of acceptance.

## Separation verification

All 65 relocated source, test, fixture, schema, example and design files were
verified by SHA-256 against their original bytes. The native integration patch
was checked by applying it to a disposable copy of its recorded source base.
Python files were parsed as syntax only. No engine modules were imported and no
WIP test or workflow was executed.

The original repository retains unrelated fixes, outputs, update packages,
credentials, Docker overrides and local application state. The running local
console remains v1.8.5-07e8f11. Production v1.8.5-a852880 was not accessed.

`relocation-manifest.json` records the original and new relative paths and file
hashes. A separate restricted recovery archive retains the pre-separation working
files. This repository publishes the isolated WIP snapshot only. It has no
supported release, deployment artifact or claim of acceptance. GitHub Actions
is disabled; publishing this snapshot does not run tests, build an appliance or
deploy infrastructure.

## Future work

Keep implementation in this project. Establish standalone tests and the adapter
contract before reconnecting it to a controlled Orchestrator integration harness.
Require explicit authorisation before executing WIP tests, target discovery or
deployment. Preserve the existing pipeline, approval and narrow recovery-retry
semantics when that future integration is undertaken.

Maintainer: John Goulden. Existing MIT licence and third-party notices apply.
