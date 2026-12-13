#![cfg(feature = "table")]
use contracts::table::{
    MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, codec::*, decision::*,
};
use model::{ChunkId, Error, Result};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
};

thread_local! { static BYTES: Cell<Option<usize>> = const { Cell::new(None) }; }
struct Count;
#[global_allocator]
static ALLOC: Count = Count;
// SAFETY: this isolated test allocator forwards every allocation to System unchanged.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get().map(|n| n + layout.size())));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
fn measured<T>(f: impl FnOnce() -> T) -> (T, usize) {
    BYTES.set(Some(0));
    let value = black_box(f());
    (value, BYTES.take().unwrap_or(usize::MAX))
}

#[test]
fn logical_order_and_bucket_match_owned_keys_without_allocating() {
    let ids = [(0, 0), (0, 255), (128, 1), (255, 255), (255, 0)].map(|(s, t)| DecisionId {
        authority: None,
        scope: [s; 32],
        transaction: TransactId([t; 16]),
    });
    for a in ids {
        for b in ids {
            let expected = (ChunkId::from_bytes(&a.key()).0[0], a.key().cmp(&b.key()));
            assert_eq!(
                measured(|| (
                    black_box(a).bucket(),
                    black_box(&a).logical_key().cmp(&b.logical_key())
                )),
                (expected, 0)
            );
        }
    }
}

fn decided(n: usize) -> DecisionRecord {
    let reservation = Reservation {
        commit_before_ms: None,
        id: DecisionId::table(TransactId([1; 16])),
        digest: [2; 32],
        attempt: 1,
        groups: vec![],
        participants: (1..=n)
            .map(|i| Participant {
                table: TableId(1),
                partition: PartitionId(i as u64),
                action: TransactId([i as u8; 16]),
            })
            .collect(),
    };
    let mut r = DecisionRecord::reserved(reservation, 42);
    r.decision = Some(Outcome::Commit);
    r.revision = 2;
    r
}

#[test]
fn record_invariants_hold_on_both_sides() -> Result<()> {
    let mut r = decided(2);
    let p = r.reservation.participants.clone();
    let foreign = decided(3).reservation.participants[2];
    for invalid in [
        vec![foreign],
        vec![p[1], p[0]],
        vec![p[0]; 2],
        vec![p[0]; 101],
    ] {
        r.acknowledged = invalid;
        r.revision = 2 + r.acknowledged.len() as u64;
        assert!(r.encode().is_err());
        assert!(
            encode_rpc_response(&TableRpcResponse::Decision(DecisionReply::Expired(
                r.clone()
            )))
            .is_err()
        );
    }
    let mut r = decided(2);
    let mut raw = r.encode()?;
    let n = raw.len();
    raw[n - 14..n - 6].fill(0);
    assert!(matches!(
        DecisionRecord::decode(&raw),
        Err(Error::Corruption(_))
    ));
    r.revision = 0;
    assert!(r.encode().is_err());
    r.revision = 2;
    r.deadline_ms = 0;
    assert!(r.encode().is_err());
    Ok(())
}

#[test]
fn maximum_frames_round_trip_and_overflow_stops_before_growth() -> Result<()> {
    let mut r = decided(MAX_TRANSACT_WRITE_ITEMS);
    let participants = r.reservation.participants.clone();
    let request = |votes| {
        TableRpcRequest::Decision(DecisionRequest::Decide {
            reservation: r.reservation.clone(),
            revision: 1,
            outcome: Outcome::Commit,
            votes,
        })
    };
    let req = request(participants.clone());
    let mut wire = encode_rpc_request(&req)?;
    assert_eq!(decode_rpc_request(&wire)?, req);
    let count = wire.len() - participants.len() * 32 - 4;
    wire[count..count + 4].copy_from_slice(&101u32.to_be_bytes());
    assert!(matches!(
        decode_rpc_request(&wire),
        Err(Error::Corruption(_))
    ));
    let oversized = request(vec![participants[0]; 101]);
    let (err, bytes) = measured(|| encode_rpc_request(&oversized));
    assert!(err.is_err() && bytes <= 256);
    for p in participants {
        r.record_ack(p, 89)?;
    }
    let page = |n| {
        TableRpcResponse::Decision(DecisionReply::Page {
            records: vec![r.clone(); n],
            next: None,
        })
    };
    let max = page(MAX_DECISION_PAGE);
    let mut wire = encode_rpc_response(&max)?;
    assert_eq!(decode_rpc_response(&wire)?, max);
    let count =
        wire.len() - 1 - MAX_DECISION_PAGE * (r.encode()?.len() - TABLE_WIRE_MAGIC.len() - 1) - 4;
    wire[count..count + 4].copy_from_slice(&65u32.to_be_bytes());
    assert!(matches!(
        decode_rpc_response(&wire),
        Err(Error::Corruption(_))
    ));
    let oversized = page(MAX_DECISION_PAGE + 1);
    let (err, bytes) = measured(|| encode_rpc_response(&oversized));
    assert!(err.is_err() && bytes <= 256);
    Ok(())
}

#[test]
fn acknowledgment_cas_reloads_winner_and_preserves_exact_preimage() -> Result<()> {
    for n in [1, 100] {
        let mut r = decided(n);
        let mut stored = r.encode()?;
        let mut stale = DecisionEvidence::decode(stored.clone())?;
        let mut old_bytes = 0;
        let mut written = 0;
        for p in r.reservation.participants.clone().into_iter().rev() {
            let mut evidence = DecisionEvidence::decode(stored.clone())?;
            let prior_len = stored.len();
            let old = evidence.acknowledge(p, 100)?.unwrap();
            assert_eq!(old, stored);
            r.record_ack(p, 100)?;
            stored = evidence.into_parts().1;
            assert_eq!(stored, r.encode()?);
            old_bytes += prior_len + stored.len();
            written += stored.len();
        }
        let p = r.reservation.participants[0];
        assert_ne!(stale.acknowledge(p, 100)?.unwrap(), stored);
        let mut replay = DecisionEvidence::decode(stored.clone())?;
        assert!(replay.acknowledge(p, 200)?.is_none());
        assert!(
            replay
                .acknowledge(decided(101).reservation.participants[100], 200)
                .is_err()
        );
        assert_eq!(replay.into_parts(), (r, stored));
        assert!(written < old_bytes);
        println!(
            "{n} participants: {old_bytes} full encoding bytes before, {written} replacement bytes after"
        );
    }
    Ok(())
}

#[test]
fn competing_acknowledgments_retry_from_durable_winner() -> Result<()> {
    let initial = decided(3);
    let p = &initial.reservation.participants;
    let mut stored = initial.encode()?;
    let mut retries = 0;
    let mut first = DecisionEvidence::decode(stored.clone())?;
    let mut other = DecisionEvidence::decode(stored.clone())?;
    assert_eq!(first.acknowledge(p[2], 1)?, Some(stored.clone()));
    stored = first.into_parts().1;
    loop {
        let expected = other.acknowledge(p[0], 2)?.unwrap();
        if expected == stored {
            stored = other.into_parts().1;
            break;
        }
        retries += 1;
        assert_eq!(retries, 1);
        other = DecisionEvidence::decode(stored.clone())?;
    }
    let mut reopened = DecisionEvidence::decode(stored.clone())?;
    assert_eq!(retries, 1);
    assert_eq!(reopened.record().acknowledged, [p[0], p[2]]);
    assert_eq!(reopened.acknowledge(p[1], 3)?, Some(stored));
    assert!(reopened.record().settled());
    assert_eq!(reopened.record().deadline_ms, 3 + TX_TOKEN_TTL_MS);
    assert_eq!(reopened.record().encode()?, reopened.into_parts().1);
    Ok(())
}
