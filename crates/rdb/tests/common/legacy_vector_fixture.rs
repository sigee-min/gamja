#![allow(clippy::unwrap_used)]

/// Rewrite a target-encoded test store to pre-#3635 legacy encoding via `encode_legacy_order_key`
/// over decoded rows, structural branch/index keys, BOUND TOAST headers, receipts, and SPFresh.
pub fn rekey_store_to_legacy(
    st: &volume::Store,
    cat: &rdb::maintenance::vector_key_rebuild::CatalogPin,
    slab: &dyn contracts::slab::SlabPort,
) {
    use branch::keys::{OVERLAY_LIVE, branch_ohist_key, branch_overlay_key};
    use contracts::{
        branch_cow::branch_hist_key,
        slab::{acquisition, release_intent::RDB_VECTOR_PREFIX},
    };
    use model::ChunkId;
    use rdb::{
        catalog::IndexMethod,
        storage::{
            keys::{
                encode_legacy_order_key as enc_l, encode_target_order_key as enc_t,
                index_entry_key, parse_row_key_table, table_row_key,
            },
            tuple::{RDB_TUPLE_MAGIC, decode_tuple},
        },
    };
    use std::collections::BTreeMap;

    let scan_all = |pfx: &[u8]| {
        let (mut out, mut cur) = (Vec::new(), None::<Vec<u8>>);
        loop {
            let p = st.scan_prefix(pfx, cur.as_deref(), 128).unwrap();
            out.extend(p.entries.iter().cloned());
            match &p.next_cursor {
                Some(n) => cur = Some(n.clone()),
                None => return out,
            }
        }
    };
    let h64 = |b: &[u8]| u64::from_le_bytes(blake3::hash(b).as_bytes()[..8].try_into().unwrap());
    let mut entries = Vec::new();
    for (kind, pfx) in [
        (0u8, b"\x83rdb/r".as_slice()),
        (0, b"\x83rdb/i"),
        (1, branch::keys::OVERLAY),
        (2, branch::keys::HIST),
        (3, branch::keys::OHIST),
    ] {
        for (k, v) in scan_all(pfx) {
            entries.push((kind, k, v));
        }
    }
    fn decode<'a>(
        kind: u8,
        k: &[u8],
        v: &'a [u8],
    ) -> (
        Vec<u8>,
        bool,
        &'a [u8],
        Option<contracts::branch::BranchId>,
        Option<u64>,
    ) {
        use branch::keys::{
            OverlayEntry as Oe, OverlayHistoryEntry as Oh, decode_branch_hist_key,
            decode_branch_ohist_key, decode_branch_overlay_key, decode_overlay_history_value,
            decode_overlay_value,
        };
        match kind {
            0 => (k.to_vec(), true, v, None, None),
            1 => {
                let (bid, uk) = decode_branch_overlay_key(k).unwrap();
                let (l, r) = match decode_overlay_value(v).unwrap() {
                    Oe::Live(b) => (true, b),
                    Oe::Tombstone => (false, &[][..]),
                };
                (uk.to_vec(), l, r, Some(bid), None)
            }
            2 => {
                let (uk, wg) = decode_branch_hist_key(k).unwrap();
                let (l, r) = match decode_overlay_history_value(v).unwrap() {
                    Oh::Live(b) => (true, b),
                    _ => (false, &[][..]),
                };
                (uk, l, r, None, Some(wg))
            }
            _ => {
                let (bid, uk, wg) = decode_branch_ohist_key(k).unwrap();
                let (l, r) = match decode_overlay_history_value(v).unwrap() {
                    Oh::Live(b) => (true, b),
                    _ => (false, &[][..]),
                };
                (uk, l, r, Some(bid), Some(wg))
            }
        }
    }
    let (mut row_map, mut idx_map, mut pk_map) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (kind, k, v) in &entries {
        let (uk, live, raw, _, _) = decode(*kind, k, v);
        if !live {
            continue;
        }
        let Some((db, oid)) = parse_row_key_table(&uk) else {
            continue;
        };
        let Some(tbl) = cat
            .tables
            .iter()
            .find(|t| t.db_id == db && t.table_oid == oid)
        else {
            continue;
        };
        let pk_b = &uk[14..];
        let tys: Vec<_> = tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let vals = decode_tuple(raw, &tys, &[], slab).unwrap();
        let old_pk = if tbl.primary_key_cols.is_empty() {
            pk_b.to_vec()
        } else {
            let pkv: Vec<_> = tbl
                .primary_key_cols
                .iter()
                .map(|&i| vals[i].clone())
                .collect();
            assert_eq!(enc_t(&pkv), pk_b);
            enc_l(&pkv)
        };
        if old_pk != pk_b {
            pk_map.insert((db, oid, pk_b.to_vec()), old_pk.clone());
            row_map.insert(uk.clone(), table_row_key(db, oid, &old_pk));
        }
        for ix in cat
            .indexes
            .iter()
            .filter(|i| i.db_id == db && i.table_oid == oid && i.method == IndexMethod::BTree)
        {
            let cols: Vec<_> = ix
                .columns
                .iter()
                .map(|c| tbl.column_index(c).unwrap())
                .collect();
            if ix.unique && cols.iter().any(|&i| vals[i].is_null()) {
                continue;
            }
            let iv: Vec<_> = cols.iter().map(|&i| vals[i].clone()).collect();
            let t_ik = index_entry_key(
                db,
                oid,
                ix.index_oid,
                &enc_t(&iv),
                (!ix.unique).then_some(pk_b),
            );
            let l_ik = index_entry_key(
                db,
                oid,
                ix.index_oid,
                &enc_l(&iv),
                (!ix.unique).then_some(old_pk.as_slice()),
            );
            if t_ik != l_ik || old_pk != pk_b {
                idx_map.insert(t_ik, (l_ik, pk_b.to_vec(), old_pk.clone()));
            }
        }
    }
    let (mut dels, mut puts, mut owners) = (Vec::new(), Vec::new(), BTreeMap::new());
    for (kind, k, val) in entries {
        let (uk, live, raw, bid, wg) = decode(kind, &k, &val);
        let is_row = uk.starts_with(b"\x83rdb/r");
        let Some((nuk, mut nv)) =
            row_map
                .get(&uk)
                .map(|n| (n.clone(), raw.to_vec()))
                .or_else(|| {
                    let (n, tp, lp) = idx_map.get(&uk)?;
                    let v = if !live || is_row || raw.is_empty() {
                        raw.to_vec()
                    } else {
                        assert_eq!(raw, tp.as_slice());
                        lp.clone()
                    };
                    Some((n.clone(), v))
                })
        else {
            continue;
        };
        let (nk, oo, no) = match (&bid, wg) {
            (None, None) => (nuk.clone(), uk.clone(), nuk),
            (Some(b), None) => {
                let nk = branch_overlay_key(b, &nuk).unwrap();
                (nk.clone(), k.clone(), nk)
            }
            (None, Some(w)) => (branch_hist_key(&nuk, w).unwrap(), uk, nuk),
            (Some(b), Some(w)) => (
                branch_ohist_key(b, &nuk, w).unwrap(),
                branch_overlay_key(b, &uk).unwrap(),
                branch_overlay_key(b, &nuk).unwrap(),
            ),
        };
        let out_v = if !live {
            val
        } else {
            if is_row
                && nv.len() >= 122
                && &nv[..6] == RDB_TUPLE_MAGIC
                && u16::from_be_bytes([nv[6], nv[7]]) == 2
            {
                assert_eq!(&nv[50..82], &ChunkId::from_bytes(&oo).0);
                nv[50..82].copy_from_slice(&ChunkId::from_bytes(&no).0);
                let sp = nv.len() - 32;
                let dg = *blake3::hash(&nv[..sp]).as_bytes();
                nv[sp..].copy_from_slice(&dg);
            }
            if is_row && wg.is_none() {
                owners.insert(ChunkId::from_bytes(&oo).0, ChunkId::from_bytes(&no).0);
            }
            if kind > 0 {
                nv.insert(0, OVERLAY_LIVE);
            }
            nv
        };
        dels.push(k);
        puts.push((nk, out_v));
    }
    let pk_h: BTreeMap<_, _> = pk_map
        .iter()
        .map(|((d, o, t), l)| ((*d, *o, h64(t)), h64(l)))
        .collect();
    if !pk_h.is_empty() {
        let pl = RDB_VECTOR_PREFIX.len();
        for (k, val) in scan_all(RDB_VECTOR_PREFIX) {
            let (db, io) = (
                u32::from_be_bytes(k[pl..pl + 4].try_into().unwrap()),
                u32::from_be_bytes(k[pl + 4..pl + 8].try_into().unwrap()),
            );
            let Some(oid) = cat
                .indexes
                .iter()
                .find(|i| i.db_id == db && i.index_oid == io)
                .map(|i| i.table_oid)
            else {
                continue;
            };
            match k.get(pl + 8).copied() {
                Some(b'k') if val.len() >= 18 => {
                    if let Some(opk) = pk_map.get(&(db, oid, val[18..].to_vec())) {
                        let mut nv = val;
                        nv[18..].copy_from_slice(opk);
                        puts.push((k, nv));
                    }
                }
                Some(b'p') => {
                    let mut list = vector::spfresh::PostingList::decode(&val).unwrap();
                    let mut rk = k.clone();
                    rk[pl + 8] = b'v';
                    list.restore_raw(st.get(&rk).unwrap().unwrap().to_vec())
                        .unwrap();
                    let mut ch = false;
                    for ph in &mut list.slot_meta.pk_hashes {
                        if let Some(&nh) = pk_h.get(&(db, oid, *ph)) {
                            *ph = nh;
                            ch = true;
                        }
                    }
                    if ch {
                        puts.push((k, list.encode().unwrap()));
                    }
                }
                _ => {}
            }
        }
    }
    for (k, val) in scan_all(acquisition::PREFIX) {
        let mut rec = acquisition::Receipt::decode(&k, &val).unwrap();
        if let Some(&no) = owners.get(&rec.0.owner.0) {
            rec.0.owner = ChunkId(no);
            dels.push(k);
            puts.push((acquisition::key(rec.0), rec.encode().unwrap()));
        }
    }
    let mut ops: Vec<_> = dels.iter().map(|k| volume::KvOp::Delete(k)).collect();
    ops.extend(puts.iter().map(|(k, v)| volume::KvOp::Put(k, v)));
    assert!(!ops.is_empty());
    st.commit_kv_ops(&ops, volume::DEFAULT_KV_COMMIT_TIMEOUT)
        .unwrap();
}
