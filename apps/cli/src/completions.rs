//! Shell completion script generator for `gamja completions <bash|zsh|fish>`.
//!
//! All command names, summaries, subcommands, and global flags flow directly
//! from [`crate::command_spec`] so completions can never drift from CLI dispatch.

use crate::command_spec::{CLI_COMMANDS, FlagValueKind, GLOBAL_FLAGS, GlobalFlagSpec};
use model::{Error, Result};
use std::fmt::Write as _;

pub fn run(shell: &str) -> Result<()> {
    println!("{}", generate(shell)?);
    Ok(())
}

pub fn generate(shell: &str) -> Result<String> {
    match shell.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(generate_bash()),
        "zsh" => Ok(generate_zsh()),
        "fish" => Ok(generate_fish()),
        _ => Err(Error::InvalidArgument(
            "usage: gamja completions <bash|zsh|fish>".into(),
        )),
    }
}

fn generate_bash() -> String {
    let top = CLI_COMMANDS
        .iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>()
        .join(" ");
    let flags = GLOBAL_FLAGS
        .iter()
        .map(|flag| flag.long)
        .collect::<Vec<_>>()
        .join(" ");

    let mut prev_cases = String::new();
    for flag in GLOBAL_FLAGS {
        if let FlagValueKind::Choices { values, .. } = flag.value {
            let pattern = match flag.short {
                Some(short) => format!("{}|-{short}", flag.long),
                None => flag.long.to_owned(),
            };
            let choices = values.join(" ");
            let _ = writeln!(
                prev_cases,
                "        {pattern})\n            COMPREPLY=( $(compgen -W \"{choices}\" -- \"${{cur}}\") )\n            return 0\n            ;;"
            );
        }
    }

    let mut cases = String::new();
    for spec in CLI_COMMANDS {
        if spec.subcommands.is_empty() {
            continue;
        }
        let subs = spec.subcommands.join(" ");
        let _ = writeln!(
            cases,
            "        {name})\n            COMPREPLY=( $(compgen -W \"{subs} {flags}\" -- \"${{cur}}\") )\n            return 0\n            ;;",
            name = spec.name,
        );
    }

    format!(
        r#"# bash completion for gamja
_gamja_completions() {{
    local cur prev cmd
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    case "${{prev}}" in
{prev_cases}        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${{cur}}") )
            return 0
            ;;
    esac

    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{top} {flags}" -- "${{cur}}") )
        return 0
    fi

    cmd="${{COMP_WORDS[1]}}"
    case "${{cmd}}" in
{cases}        *)
            COMPREPLY=( $(compgen -W "{flags}" -- "${{cur}}") )
            return 0
            ;;
    esac
}}
complete -F _gamja_completions gamja"#
    )
}

fn format_zsh_flag(flag: &GlobalFlagSpec) -> String {
    let spec_head = match flag.short {
        Some(short) => format!(
            "'(-{short} {})'{{-{short},{}}}'[{}]",
            flag.long, flag.long, flag.description
        ),
        None => format!("'{}[{}]", flag.long, flag.description),
    };
    match flag.value {
        FlagValueKind::None => format!("{spec_head}'"),
        FlagValueKind::Choices { label, values } => {
            format!("{spec_head}:{label}:({})'", values.join(" "))
        }
        FlagValueKind::Text(label) => format!("{spec_head}:{label}:'"),
        FlagValueKind::Directory(label) => format!("{spec_head}:{label}:_files -/'"),
    }
}

fn generate_zsh() -> String {
    let mut top_entries = String::new();
    for spec in CLI_COMMANDS {
        let _ = writeln!(top_entries, "        '{}:{}'", spec.name, spec.summary);
    }

    let mut flag_lines = String::new();
    for flag in GLOBAL_FLAGS {
        let _ = writeln!(flag_lines, "        {} \\", format_zsh_flag(flag));
    }

    let mut sub_cases = String::new();
    for spec in CLI_COMMANDS {
        if spec.subcommands.is_empty() {
            continue;
        }
        let quoted = spec
            .subcommands
            .iter()
            .map(|sub| format!("'{sub}'"))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            sub_cases,
            "        {name})\n            _values 'subcommand' {quoted}\n            ;;",
            name = spec.name,
        );
    }

    format!(
        r#"#compdef gamja
# zsh completion for gamja

_gamja() {{
    local -a commands
    commands=(
{top_entries}    )

    _arguments -C \
{flag_lines}        '1: :->cmds' \
        '*::arg:->args'

    case "$state" in
        cmds)
            _describe -t commands 'gamja command' commands
            ;;
        args)
            case "$words[1]" in
{sub_cases}            esac
            ;;
    esac
}}

compdef _gamja gamja"#
    )
}

fn generate_fish() -> String {
    let mut lines = String::from("# fish completion for gamja\ncomplete -c gamja -f\n");
    for spec in CLI_COMMANDS {
        let _ = writeln!(
            lines,
            "complete -c gamja -n '__fish_use_subcommand' -a '{}' -d '{}'",
            spec.name, spec.summary
        );
        for &sub in spec.subcommands {
            let _ = writeln!(
                lines,
                "complete -c gamja -n '__fish_seen_subcommand_from {}' -a '{sub}'",
                spec.name
            );
        }
    }
    for flag in GLOBAL_FLAGS {
        let long_name = flag.long.trim_start_matches('-');
        let short_opt = flag
            .short
            .map(|short| format!(" -s {short}"))
            .unwrap_or_default();
        match flag.value {
            FlagValueKind::None => {
                let _ = writeln!(
                    lines,
                    "complete -c gamja -l {long_name}{short_opt} -d '{}'",
                    flag.description
                );
            }
            FlagValueKind::Choices { values, .. } => {
                let _ = writeln!(
                    lines,
                    "complete -c gamja -l {long_name}{short_opt} -xa '{}' -d '{}'",
                    values.join(" "),
                    flag.description
                );
            }
            FlagValueKind::Text(_) | FlagValueKind::Directory(_) => {
                let _ = writeln!(
                    lines,
                    "complete -c gamja -l {long_name}{short_opt} -r -d '{}'",
                    flag.description
                );
            }
        }
    }
    lines.trim_end().to_owned()
}
