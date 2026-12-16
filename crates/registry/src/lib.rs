#![forbid(unsafe_code)]
//! Embedded OCI Distribution protocol adapter over object/state service contracts.
pub mod authentication;
mod blob;
pub mod console;
mod discovery;
pub mod ecr;
mod manifest;
mod server;
mod storage;
mod upload;
pub mod wire;
pub use authentication::{Action, Authorizer, ClientPeer, EcrAuthzRequest, EcrGrant};
pub use contracts::stream_admission::{PlaneAdmissionHook, PlaneThrottleError};
pub use server::{Config, Gateway, MemoryReserve, PersistentState};

#[test]
fn registry_requires_persisted_keys() {
    use contracts::test_support::assert_required_keys;
    let record = manifest::Record {
        digest: "digest".into(),
        key: "key".into(),
        media: "media".into(),
        size: 1,
        incarnation: "inc".into(),
        subject: None,
        artifact_type: None,
        annotations: Default::default(),
        pushed_at_secs: 1,
    };
    assert_required_keys(&record, &["pushed_at_secs"], &[]);
    let orphan = manifest::Orphan {
        repo: "repo".into(),
        digest: record.digest,
        key: record.key,
        claimed: false,
    };
    assert_required_keys(&orphan, &["claimed"], &[]);
    let upload = upload::Upload {
        binding: upload::Binding {
            id: "upload".into(),
            repo: orphan.repo,
            incarnation: record.incarnation,
            dataset: 1,
        },
        owner: "owner".into(),
        bytes: 0,
        parts: 0,
        phase: upload::UploadPhase::Active,
        expires: 1,
        digest: None,
        generation: None,
        cleanup: 0,
        sha256_state: Some(upload::Sha256Checkpoint::new()),
    };
    assert_required_keys(&upload, &[], &["sha256_state"]);
}
