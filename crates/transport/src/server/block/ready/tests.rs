use super::*;
use crate::server::{BlockServices, MultiplexServices, ServerConfig, ServerState, auth};
use contracts::{
    admission::Credits,
    block::{Attachment, ReadySectorPairing, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::io::Class;
use std::{sync::mpsc, time::Duration};
use tokio::sync::Semaphore;

struct WaitingForWriter {
    entered: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}
impl BlockOwner for WaitingForWriter {
    fn read(&self, _: Access, _: u64, _: &mut [u8]) -> Result<()> {
        unreachable!()
    }
    fn write(&self, _: Access, _: u64, _: &[u8]) -> Result<()> {
        unreachable!()
    }
    fn discard(&self, _: Access, _: u64, _: usize) -> Result<()> {
        unreachable!()
    }
    fn flush(&self, _: Access) -> Result<()> {
        unreachable!()
    }
    fn ready_sector_pairing(&self) -> ReadySectorPairing {
        ReadySectorPairing::AtWriter
    }
    fn write_and_claim_ready_peer(
        &self,
        first: BufferedSectorWrite,
        take: &mut dyn FnMut() -> Option<BufferedSectorWrite>,
    ) -> (Result<()>, Option<Result<()>>) {
        assert_eq!(first.body.as_ref(), &[1; SECTOR_BYTES]);
        self.entered.send(()).unwrap();
        self.release
            .lock()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        let peer = take().unwrap();
        assert_eq!(
            (first.access, peer.offset, peer.body.as_ref()),
            (peer.access, SECTOR_BYTES as u64, &[2; SECTOR_BYTES][..])
        );
        (Ok(()), Some(Err(Error::Unauthorized)))
    }
}

#[tokio::test]
async fn writer_offer_accepts_an_admitted_peer_after_the_leader_starts() -> Result<()> {
    let ((sig, entered), (rel, gate)) = (mpsc::channel(), mpsc::channel());
    let owner = Arc::new(WaitingForWriter {
        entered: sig,
        release: Mutex::new(gate),
    });
    let writer = [5; 16];
    let credits = Credits::new(2, 16 << 20, 1 << 20, [true, false, false])?;
    let mut config = ServerConfig::loopback(0, "cow-ready-writer-fixture-token-for-loopback");
    config.node_credits = Some(credits.clone());
    let state = ServerState {
        authorization: Some(auth::Authorization::new(&config.token)?),
        config,
        workers: Arc::new(Semaphore::new(2)),
        services: MultiplexServices::default().with_block(BlockServices {
            owner: owner.clone(),
            local_writer: Some(writer),
        }),
        catalog_leases: Arc::new(crate::server::catalog::LeaseTable::default()),
        rpc_metrics: crate::metrics::RpcMetrics::new(),
        keep_alive: true,
        block_checkpoint: None,
        attachment_recovery: None,
        block_ready: None,
    };
    let lane = Arc::new(ReadyLane::default());
    let access = Access {
        volume: VolumeId([3; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer,
        },
    };
    let mut replies = Vec::new();
    for i in 0..2 {
        let work = work::PreparedMessage::new(
            work::admit_class(&state, Class::Block, SECTOR_BYTES).await?,
        );
        let (reply, resp) = oneshot::channel();
        replies.push(resp);
        lane.schedule(
            Job {
                access,
                offset: (i * SECTOR_BYTES) as u64,
                work,
                bytes: vec![i as u8 + 1; SECTOR_BYTES],
                reply,
            },
            owner.clone(),
            None,
        );
        if i == 0 {
            entered.recv_timeout(Duration::from_secs(3)).unwrap();
        }
    }
    assert_eq!(credits.stats().classes[Class::Block as usize].requests, 2);
    assert!(lane.offered.lock().as_ref().unwrap().second.is_some());
    rel.send(()).unwrap();
    let [first, second] = replies.try_into().ok().unwrap();
    tokio::time::timeout(Duration::from_secs(3), first)
        .await
        .unwrap()
        .unwrap()?;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), second)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Unauthorized)
    ));
    assert_eq!(credits.stats().classes[Class::Block as usize].requests, 0);
    assert!(lane.offered.lock().is_none());
    Ok(())
}
