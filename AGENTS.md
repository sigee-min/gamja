# Gamja

## Starting a change

- Branches, commits and collaboration — [GitHub Flow](.agents/skills/github-flow/SKILL.md)
- Component ownership and shared primitives — [Architecture skill](.agents/skills/gamja-architecture/SKILL.md)

## Choosing checks

- Build, test and lint commands — [CI guide](tools/ci/README.md)
- Tool versions and task definitions — [mise configuration](.config/mise.toml)
- Test profiles — [nextest configuration](.config/nextest.toml)
- Durability test selection — [durability filter](.config/nextest.durability.filter)

## Investigating a failed check

- Crate dependency boundaries — [DAG check](tools/ci/dag.sh)
- Architecture and storage invariants — [architecture tests](crates/contracts/tests/architecture.rs)
- Restricted APIs — [Clippy configuration](clippy.toml)
- Dependency and license checks — [cargo-deny configuration](.config/deny.toml)

## Preparing a pull request

- Change summary, verification evidence and review checklist —
  [PR template](.github/pull_request_template.md)
