# Repository guidelines

## Backward compatibility

Backward compatibility is not a goal of this project. Do not consider backward compatibility unless the user explicitly asks for it.

## Sandbox executor probing

The runtime’s sandbox executor probing and preflight checks must exactly match Anthropic upstream behavior. Do not add fork-specific probes or preflight checks.

## Machine-specific rule for `zpan-mba2022`

When the local machine's name is `zpan-mba2022`:

- Never run tests locally. Only truct CI.
- Don't run any command with `sandbox-exec` locally. When you need a temporary probe, use a temporary branch and temporary CI job. Delete that branch after the probe.
- Don't trust any probing/testing result from a local run of `sandbox-exec` or the sandbox runtime.

## Release preparation

Check both the `carderne` and `anthropic` remotes for changes when preparing a release. Functionally integrate changes from both while preserving local modifications and additions. If changes conflict, present the integration options to the user and ask which to choose before proceeding.
