//! Macro expansion for the tagged `ControllerCommand` inventory.

macro_rules! define_controller_commands {
    (@is_table table) => { true };
    (@is_table leaf) => { false };
    (
        struct_variants {
            $(
                $(#[$smeta:meta])*
                $sgroup:ident $svariant:ident ($stag:literal) {
                    $( $(#[$sfmeta:meta])* $sfield:ident : $sfty:ty ),* $(,)?
                }
                $(validate [$($svp:ident),+] => $svbody:expr;)?
                => |$satx:ident, $sameta:ident, $sactx:ident| $sabody:expr
            ),+ $(,)?
        }
        tuple_variants {
            $(
                $(#[$tmeta:meta])*
                $tgroup:ident $tvariant:ident ($ttag:literal) ($tty:ty)
                $(validate [$tvp:ident] => $tvbody:expr;)?
                => |$tatx:ident, $tameta:ident, $tactx:ident, $tcmd:ident| $tabody:expr
            ),+ $(,)?
        }
    ) => {
        /// Deterministic state-machine command replicated inside `ReplicatedBatch`.
        ///
        /// Oversized payloads and `AuditInput` fields are heap-boxed to keep
        /// `size_of::<ControllerCommand>()` within a single 64-byte cache line across group-commit
        /// queues and `Batch` vectors while preserving byte-for-byte identical internally tagged
        /// (`cmd`) JSON wire format.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
        pub enum ControllerCommand {
            /// No-op barrier entry committed when a new leader takes office.
            Noop {},
            /// Deduplicate execution of `command` by client `request_id` inside `ControllerStore` apply.
            Deduplicated(Box<DeduplicatedCommand>),
            /// Coalesced group-commit batch executed inside a single Raft replication + single KV commit.
            Batch { commands: Vec<ControllerCommand> },
            $(
                $(#[$smeta])*
                $svariant {
                    $( $(#[$sfmeta])* $sfield: $sfty, )*
                },
            )+
            $(
                $(#[$tmeta])*
                $tvariant($tty),
            )+
        }

        impl ControllerCommand {
            const fn is_table_command(&self) -> bool {
                match self {
                    Self::Noop {} | Self::Deduplicated(_) | Self::Batch { .. } => false,
                    $(Self::$svariant { .. } => define_controller_commands!(@is_table $sgroup),)+
                    $(Self::$tvariant(_) => define_controller_commands!(@is_table $tgroup),)+
                }
            }

            /// Validate stateless command invariants, returning a structured rejection reason on failure.
            pub(in crate::store) fn validate_payload(
                &self,
            ) -> std::result::Result<(), (RejectedKind, String)> {
                match self {
                    Self::Noop {} => Ok(()),
                    Self::Deduplicated(inner) => validate_deduplicated(inner),
                    Self::Batch { commands } => {
                        for cmd in commands {
                            cmd.validate_payload()?;
                        }
                        Ok(())
                    }
                    $(
                        Self::$svariant { $($( $svp, )+)? .. } => {
                            let res: Result<()> = Ok(()) $(.and_then(|()| $svbody))?;
                            res.map_err(map_invalid_arg)
                        }
                    )+
                    $(
                        Self::$tvariant(_v) => {
                            $(let $tvp = _v;)?
                            let res: Result<()> = Ok(()) $(.and_then(|()| $tvbody))?;
                            res.map_err(map_invalid_arg)
                        }
                    )+
                }
            }

            /// Public validation entrypoint returning `model::Result<()>`.
            pub fn validate(&self) -> Result<()> {
                self.validate_payload()
                    .map_err(|(kind, message)| kind.into_error(message))
            }

            /// Dispatch a single leaf command inside an active write transaction.
            pub(in crate::store) fn apply_leaf(
                self,
                tx: &volume::kv::WriteTransaction<'_>,
                meta: &mut RaftMeta,
                ctx: ApplyContext<'_>,
            ) -> ApplyResult {
                if self.is_table_command() {
                    tables::pre_apply_table_guards(tx, &self)?;
                }
                match self {
                    Self::Noop {} | Self::Deduplicated(_) | Self::Batch { .. } => {
                        unreachable!("structural commands are handled in apply_command_in_tx")
                    }
                    $(
                        Self::$svariant { $($sfield),* } => {
                            let ($satx, $sameta, $sactx) = (tx, meta, ctx);
                            $sabody
                        }
                    )+
                    $(
                        Self::$tvariant($tcmd) => {
                            let ($tatx, $tameta, $tactx) = (tx, meta, ctx);
                            $tabody
                        }
                    )+
                }
            }
        }
    };
}

pub(super) use define_controller_commands;
