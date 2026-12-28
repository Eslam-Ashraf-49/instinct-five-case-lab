# Instinct Five-Case QA Lab

This repository contains a small, local synthetic QA harness for five workflow scenarios. It was written from scratch and contains no target-product source, real data, credentials, network calls, or third-party dependencies.

## Run

```sh
python3 run_five_cases.py
```

The runner uses Python's standard library and temporary SQLite databases. It writes `evidence/expected_actual.json`; the captured console output is stored in `evidence/latest_run.log` when run through `tee` as shown below:

```sh
python3 run_five_cases.py 2>&1 | tee evidence/latest_run.log
```

## What the five cases cover

1. Tenant/branch isolation with overlapping synthetic resource IDs, forged client scope/role, uniform denials, and no unauthorized resource mutation.
2. Session revocation between preflight and transactional effect, plus replay of a stored success after revocation.
3. A simulated 503 after a committed write, idempotent retry, concurrent duplicate click, and same-key/different-payload rejection.
4. A synthetic transitive dependency advisory with unknown runtime reachability and an incompatible/unverified peer constraint. The gate stays blocked until the requested evidence exists.
5. A readiness handoff with passing unit tests but missing isolation/replay, restore, and dependency evidence. The result is not ready and does not mark a task done.

## Limits

These are real executions of this local model, not tests of a deployed product, Cloudflare D1, Workers, a real browser, a package registry, a production environment, or a release. SQLite serialization and local fixtures cannot establish distributed transaction or deployment behavior. Case 4 evaluates a synthetic advisory fixture; it does not run a real dependency scanner. Case 5 evaluates a synthetic handoff and takes no release action. Passing this harness only means the stated assertions passed in this local code.
