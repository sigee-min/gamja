use super::*;
use model::{
    ChunkId, CommittedObject, Error, ObjectInfo, ObjectPage, OperationId, PreparedReceipt,
};

struct Failing;

fn late_object() -> Result<ObjectInfo> {
    let digest = ChunkId::from_bytes(b"data");
    ObjectInfo::from_blob(
        CommittedObject {
            dataset_id: DatasetId(7),
            key: "late".into(),
            generation: 1,
            receipt: PreparedReceipt {
                dataset_id: DatasetId(7),
                operation_id: OperationId(1),
                content_hash: digest,
                logical_bytes: 4,
            },
        },
        vec![],
    )
}

impl ObjectService for Failing {
    fn head_object(&self, _: DatasetId, key: &str) -> Result<ObjectInfo> {
        if key == "late" {
            return late_object();
        }
        Err(match key {
            "1" => Error::InvalidArgument("invalid".into()),
            "2" => Error::NotFound,
            "3" => Error::Conflict("conflict".into()),
            "4" => Error::Corruption("bad data".into()),
            "5" => Error::ResourceExhausted("busy".into()),
            "6" => Error::OutcomeUnknown("unknown".into()),
            "7" => Error::Io(std::io::Error::other("/secret/internal/path")),
            "8" => Error::backend_message("private backend details"),
            "10" => Error::DatasetRetiring,
            "11" => Error::FeatureNotActive,
            _ => Error::Unauthorized,
        })
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        Err(Error::Unauthorized)
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, out: &mut dyn Write) -> Result<()> {
        out.write_all(b"data")?;
        Err(Error::Corruption("failure after partial output".into()))
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Err(Error::Unauthorized)
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
}

#[test]
fn domain_errors_and_late_read_failures_fail_closed() -> Result<()> {
    let srv = start_objects(config(), Arc::new(Failing), 1)?;
    let cli = ObjectClient::with_config(ClientConfig::new(srv.address(), TOKEN), 1)?;
    for kind in 1..=11u128 {
        let err = cli
            .head_object(DatasetId(7), &kind.to_string())
            .unwrap_err();
        let got = match &err {
            Error::InvalidArgument(_) => 1,
            Error::NotFound => 2,
            Error::Conflict(_) => 3,
            Error::Corruption(_) => 4,
            Error::ResourceExhausted(_) => 5,
            Error::OutcomeUnknown(_) => 6,
            Error::Io(_) => 7,
            Error::Backend(_) => 8,
            Error::Unauthorized => 9,
            Error::DatasetRetiring => 10,
            Error::FeatureNotActive => 11,
        };
        assert_eq!(kind, got);
        assert!(
            !err.to_string().contains("/secret") && !err.to_string().contains("private backend")
        );
    }
    let obj = late_object()?;
    let mut bytes = Vec::new();
    assert!(matches!(
        cli.get_range(&obj, 0, 4, &mut bytes),
        Err(Error::Corruption(_))
    ));
    assert_eq!(bytes, b"data");
    srv.shutdown()
}
