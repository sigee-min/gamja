//! Console defaults and responses for Hybrid and Multi-Vector queries.

use contracts::table::{
    HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp, TableId,
};
use model::Result;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};

/// [`HybridQueryReq`] with the Console defaults: `explain` is on, a null `fusion` is the
/// contract default, and blank index names and query text count as absent.
#[derive(Clone, Debug, PartialEq)]
pub struct HybridSearchReq(pub HybridQueryReq);

impl<'de> Deserialize<'de> for HybridSearchReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut obj = Map::<String, Value>::deserialize(deserializer)?;
        obj.retain(|name, value| name != "fusion" || !value.is_null());
        obj.entry("explain").or_insert(Value::Bool(true));
        let mut req: HybridQueryReq =
            serde_json::from_value(Value::Object(obj)).map_err(de::Error::custom)?;
        req.dense_index = req.dense_index.filter(|s| !s.trim().is_empty());
        req.sparse_index = req.sparse_index.filter(|s| !s.trim().is_empty());
        req.text_query = req.text_query.filter(|s| !s.trim().is_empty());
        Ok(Self(req))
    }
}

/// [`MultiVectorQueryReq`] with the Console default: `explain` is on.
#[derive(Clone, Debug, PartialEq)]
pub struct MultiVecSearchReq(pub MultiVectorQueryReq);

impl<'de> Deserialize<'de> for MultiVecSearchReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut obj = Map::<String, Value>::deserialize(deserializer)?;
        obj.entry("explain").or_insert(Value::Bool(true));
        serde_json::from_value(Value::Object(obj))
            .map(Self)
            .map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct HybridSearchResp {
    pub table: String,
    pub table_id: u64,
    #[serde(flatten)]
    pub result: HybridQueryResp,
}

#[derive(Clone, Debug, Serialize)]
pub struct MultiVecSearchResp {
    pub table: String,
    pub table_id: u64,
    #[serde(flatten)]
    pub result: MultiVectorQueryResp,
}

pub(super) fn build_multivec_query_req(
    table_id: TableId,
    mut input: MultiVecSearchReq,
) -> Result<MultiVectorQueryReq> {
    input.0.table_id = table_id;
    Ok(input.0)
}
