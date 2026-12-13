//! Vector delta, SPFresh index, and vector extent key codecs.

use super::{
    META_TAG, check_key_len, decode_composite_table_key, decode_pk_slash_sk, indexed_header,
    indexed_pk_prefix, indexed_u32_key, table_header,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::{Error, Result};

const VEC_DELTA_TAG: &[u8] = b"/vec_delta/";
const VEC_LIST_TAG: &[u8] = b"/vec_list/";
const VEC_RAW_TAG: &[u8] = b"/vec_raw/";
const SPFRESH_ID_TAG: &[u8] = b"spfresh_id/";
const SPFRESH_MAP_TAG: &[u8] = b"spfresh_map/";

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/`.
pub fn vec_delta_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[VEC_DELTA_TAG], vidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/`.
pub fn vec_delta_pk_prefix(table_id: TableId, vidx_id: u32, pk: &KeyScalar) -> Result<Vec<u8>> {
    indexed_pk_prefix(table_id, VEC_DELTA_TAG, vidx_id, &pk.validated()?)
}

/// Returns `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/<sk_ord>`.
pub fn vec_delta_key(table_id: TableId, vidx_id: u32, key: &TableKey) -> Result<Vec<u8>> {
    let (pk, sk) = key.validated_parts()?;
    let mut out = indexed_pk_prefix(table_id, VEC_DELTA_TAG, vidx_id, &pk)?;
    if let Some(sk) = sk {
        sk.append_order_key(&mut out);
    }
    check_key_len(out.len())?;
    Ok(out)
}

/// Decodes `\x82tbl/<table_id_be>/vec_delta/<vidx_id_be>/<pk_ord>/<sk_ord>`.
pub fn decode_vec_delta_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = vec_delta_index_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("vec_delta key prefix mismatch".into()))?;
    decode_pk_slash_sk(rest)
}

/// Returns `\x82tbl/<table_id_be>/vec_list/`.
pub fn vec_list_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[VEC_LIST_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/vec_list/<vidx_id_be>/`.
pub fn vec_list_extent_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[VEC_LIST_TAG], vidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/vec_list/<vidx_id_be>/<list_id_be>`.
pub fn vec_list_extent_key(table_id: TableId, vidx_id: u32, list_id: u32) -> Result<Vec<u8>> {
    indexed_u32_key(table_id, &[VEC_LIST_TAG], vidx_id, list_id)
}

/// Returns `\x82tbl/<table_id_be>/vec_raw/`.
pub fn vec_raw_extent_table_prefix(table_id: TableId) -> Result<Vec<u8>> {
    table_header(table_id, &[VEC_RAW_TAG], 0)
}

/// Returns `\x82tbl/<table_id_be>/vec_raw/<vidx_id_be>/`.
pub fn vec_raw_extent_index_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[VEC_RAW_TAG], vidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/vec_raw/<vidx_id_be>/<list_id_be>`.
pub fn vec_raw_extent_key(table_id: TableId, vidx_id: u32, list_id: u32) -> Result<Vec<u8>> {
    indexed_u32_key(table_id, &[VEC_RAW_TAG], vidx_id, list_id)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_cold/<vidx_id_hex>`.
pub fn spfresh_cold_meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    super::ColdManifestKind::Dense.key(table_id, vidx_id)
}

/// Logical hot posting + raw bytes, committed alongside the index manifest.
pub(crate) fn spfresh_hot_bytes_key(table: TableId, index: u32) -> Result<Vec<u8>> {
    table_header(
        table,
        &[META_TAG, b"spfresh_hot_bytes/", &index.to_be_bytes()],
        0,
    )
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_dir/<vidx_id_be>`.
pub fn spfresh_dir_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    table_header(
        table_id,
        &[META_TAG, b"spfresh_dir/", &vidx_id.to_be_bytes()],
        0,
    )
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/`.
pub fn spfresh_map_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[META_TAG, SPFRESH_MAP_TAG], vidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<comp_key>`.
pub fn spfresh_map_key(table_id: TableId, vidx_id: u32, comp_key: &[u8]) -> Result<Vec<u8>> {
    let mut out = indexed_header(
        table_id,
        &[META_TAG, SPFRESH_MAP_TAG],
        vidx_id,
        comp_key.len(),
    )?;
    out.extend_from_slice(comp_key);
    Ok(out)
}

/// Decodes `\x82tbl/<table_id_be>/meta/spfresh_map/<vidx_id_be>/<comp_key>` into `TableKey`.
pub fn decode_spfresh_map_key(table_id: TableId, vidx_id: u32, raw: &[u8]) -> Result<TableKey> {
    let prefix = spfresh_map_prefix(table_id, vidx_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::Corruption("spfresh_map key prefix mismatch".into()))?;
    decode_composite_table_key(rest)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_id/<vidx_id_be>/`.
pub fn spfresh_id_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    indexed_header(table_id, &[META_TAG, SPFRESH_ID_TAG], vidx_id, 0)
}

/// Returns `\x82tbl/<table_id_be>/meta/spfresh_id/<vidx_id_be>/<id_be>`.
pub fn spfresh_id_key(table_id: TableId, vidx_id: u32, id: u64) -> Result<Vec<u8>> {
    let id = id.to_be_bytes();
    let mut out = indexed_header(table_id, &[META_TAG, SPFRESH_ID_TAG], vidx_id, id.len())?;
    out.extend_from_slice(&id);
    Ok(out)
}

/// Returns the prefix for this index's pending SPFresh directory release intent.
pub(crate) fn spfresh_dir_release_prefix(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    table_header(
        table_id,
        &[META_TAG, b"spfresh_dir_release/", &vidx_id.to_be_bytes()],
        0,
    )
}

/// Returns the per-index SPFresh directory format stamp key.
pub fn spfresh_dir_format_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
    table_header(
        table_id,
        &[META_TAG, b"spfresh_dir_format/", &vidx_id.to_be_bytes()],
        0,
    )
}

/// One publication can be in flight per table under the posting generation lock.
pub(crate) fn lire_commit_key(table: TableId) -> Result<Vec<u8>> {
    super::meta_key(table, b"lire_commit")
}

/// Compact typed staging keys preserve the full legal composite map key length.
pub(crate) struct LireKeys {
    pub prefix: Vec<u8>,
    live: [Vec<u8>; 4],
}

impl LireKeys {
    pub fn new(table: TableId, index: u32) -> Result<Self> {
        Ok(Self {
            prefix: indexed_header(table, &[b"/lire/"], index, 0)?,
            live: [
                vec_list_extent_index_prefix(table, index)?,
                vec_raw_extent_index_prefix(table, index)?,
                spfresh_map_prefix(table, index)?,
                spfresh_id_prefix(table, index)?,
            ],
        })
    }

    pub fn staged(&self, key: &[u8]) -> Result<Vec<u8>> {
        for (tag, prefix) in self.live.iter().enumerate() {
            if let Some(rest) = key.strip_prefix(prefix.as_slice()) {
                let mut out = self.prefix.clone();
                out.push(tag as u8);
                out.extend_from_slice(rest);
                return Ok(out);
            }
        }
        Err(Error::corruption("unexpected LIRE mutation key"))
    }

    pub fn destination(&self, key: &[u8]) -> Result<(Vec<u8>, bool)> {
        let (&tag, rest) = key
            .strip_prefix(self.prefix.as_slice())
            .and_then(|k| k.split_first())
            .ok_or_else(|| Error::corruption("invalid LIRE staging key"))?;
        match tag {
            0 | 1 if rest.len() == 4 => (),
            2 => {
                decode_composite_table_key(rest)?;
            }
            3 if rest.len() == 8 => (),
            _ => return Err(Error::corruption("unknown LIRE staging key")),
        }
        let mut out = self.live[usize::from(tag)].clone();
        out.extend_from_slice(rest);
        Ok((out, tag < 2))
    }
}
