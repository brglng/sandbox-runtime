# Repository guidelines

## Backward compatibility

Backward compatibility is not a goal of this project. Do not consider backward compatibility unless the user explicitly asks for it.

## Sandbox executor probing

The runtime’s sandbox executor probing and preflight checks must exactly match Anthropic upstream behavior. Do not add fork-specific probes or preflight checks.

## Release preparation

Check both the `carderne` and `anthropic` remotes for changes when preparing a release. Functionally integrate changes from both while preserving local modifications and additions. If changes conflict, present the integration options to the user and ask which to choose before proceeding.
