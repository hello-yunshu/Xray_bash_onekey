# Preflight staging path typo

Before Docker launch, one read-only `sha256sum` preflight referenced the recovery binary under `bash-owned-cert-orphan-round21-20261207/build/`, while the builder had initially written it under the sibling staging directory `cert-go-owned-orphan-round21-20261207/build/`.

- Failed subcommand: `sha256sum ~/xray-go-work/d2-14-round20/build-16e7/idleleo ~/xray-go-work/bash-owned-cert-orphan-handoff-round21-20261207/build/idleleo-recover`
- Result: candidate hash printed; recovery path reported “No such file or directory”; `sha256sum` return code 1.
- No Docker container, product command, filesystem mutation, or certificate operation occurred in this attempt.
- Recovery artifact and build logs were copied into the new staging directory and re-hashed before the successful isolated run. Full successful hashes are in `build/` and `logs/candidate-and-runtime.sha256`.
