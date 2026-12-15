# Gamja

## Engineering constitution

1. Subtract before adding: solve features and fixes by deleting redundant layers, dead branches, and duplicate paths first.
2. Burden of proof on keeping: every rule, branch, abstraction, or compatibility gate must justify its existence.
3. Single authority (SSOT): keep one canonical contract/path per concept; no parallel adapters or duplicate validators.
4. Pre-release (`0.1.0`) single-tree hard cut: do NOT add legacy protocol/schema compatibility shims (`V1`-`V4`), rolling-upgrade migration gates, or dual-path fallbacks — replace in-place on the single current contract.
5. Verify directly from code, tests, and outputs instead of guessing.

## Starting a change

- Branches, commits and collaboration — [GitHub Flow](.agents/skills/github-flow/SKILL.md)
- Check the owning crate and its public contracts before editing a shared interface.

## Choosing checks

- Build, test and lint commands — [CI guide](tools/ci/README.md)
- Tool versions and task definitions — [mise configuration](.config/mise.toml)
- Test profiles — [nextest configuration](.config/nextest.toml)
- Durability test selection — [durability filter](.config/nextest.durability.filter)

## Investigating a failed check

- Crate dependency boundaries — [DAG check](tools/ci/dag.py)
- Architecture and storage invariants — [architecture tests](crates/contracts/tests/architecture.rs)
- Restricted APIs — [Clippy configuration](clippy.toml)
- Dependency and license checks — [cargo-deny configuration](.config/deny.toml)

## Preparing a pull request

- Summarize the change and verification in the [PR template](.github/pull_request_template.md).
