#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
mod integration {
    mod binary_wire;
    mod catalog_ops;
    mod common;
    mod failover;
    mod fault_skew;
    mod feature_gate;
    mod ops_audit;
    mod pki_quorum;
    mod platform_id_authority;
    mod platform_tables;
    mod read_index_isolation;
    mod scale_10k;
    mod table_split;
}
