use contracts::{
    ObjectService,
    block::{
        Access, Attachment, BlockOwner, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeId, VolumeLayout,
        flush_after_write_error,
    },
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::Pool;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::{
    BlockClient, ClientConfig, ObjectClient, ServerConfig, start_block, start_objects,
};

struct BlockRoute {
    owner_epoch: OwnerEpoch,
    owner: Arc<dyn BlockOwner>,
}

struct BlockFrontend {
    layout: VolumeLayout,
    routes: Arc<OwnerMap<BlockRoute>>,
    attachment: Attachment,
    max_io_bytes: usize,
}

impl BlockFrontend {
    fn new(
        layout: VolumeLayout,
        routes: Arc<OwnerMap<BlockRoute>>,
        attachment: Attachment,
    ) -> Result<Self> {
        attachment.validate()?;
        let mut max_io_bytes = MAX_BLOCK_IO_BYTES;
        for &shard in layout.active_shards() {
            let route = routes
                .get(shard)
                .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
            max_io_bytes = max_io_bytes.min(route.owner.max_io_bytes());
        }
        Ok(Self {
            layout,
            routes,
            attachment,
            max_io_bytes,
        })
    }

    fn target(&self, shard: ShardId) -> Result<(Access, &dyn BlockOwner)> {
        let route = self
            .routes
            .get(shard)
            .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
        Ok((
            Access {
                volume: self.layout.volume(),
                shard,
                owner_epoch: route.owner_epoch,
                attachment: self.attachment,
            },
            route.owner.as_ref(),
        ))
    }

    fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        for span in self
            .layout
            .segments_with_limit(offset, output.len(), self.max_io_bytes)?
        {
            let (access, owner) = self.target(span.shard)?;
            owner.read(
                access,
                span.offset,
                &mut output[span.buffer_offset..][..span.len],
            )?;
        }
        Ok(())
    }

    fn write(&self, offset: u64, input: &[u8]) -> Result<()> {
        for (accepted, span) in self
            .layout
            .segments_with_limit(offset, input.len(), self.max_io_bytes)?
            .enumerate()
        {
            let (access, owner) = self.target(span.shard)?;
            if let Err(error) = owner.write(
                access,
                span.offset,
                &input[span.buffer_offset..][..span.len],
            ) {
                return if accepted == 0 {
                    Err(error)
                } else {
                    Err(Error::OutcomeUnknown(
                        format!("{accepted} block spans committed before failure: {error}").into(),
                    ))
                };
            }
        }
        Ok(())
    }

    fn write_and_flush(&self, offset: u64, input: &[u8]) -> Result<()> {
        self.write(offset, input)?;
        for &shard in self.layout.active_shards() {
            let (access, owner) = self.target(shard)?;
            owner.flush(access).map_err(flush_after_write_error)?;
        }
        Ok(())
    }
}

const TOKEN: &str = "authorization-token-only-for-loopback-tests";
fn mk_pool(p: &Path) -> Pool {
    Pool::create_image(p, 128 << 20, volume::Limits::default()).unwrap()
}

mod durability {
    use super::*;
    #[test]
    fn multi_owner_block_routing_fencing_and_flush_uncertainty() {
        let work = tempfile::tempdir().unwrap();
        let (ids, paths) = (
            [ShardId(7), ShardId(11)],
            [work.path().join("w"), work.path().join("e")],
        );
        let (vol, epoch, att) = (
            VolumeId([7; 16]),
            OwnerEpoch(3),
            Attachment {
                generation: 1,
                writer: [9; 16],
            },
        );
        let layout = || {
            VolumeLayout::new(
                vol,
                (SECTOR_BYTES * 8) as u64,
                (SECTOR_BYTES * 2) as u64,
                ids.to_vec(),
            )
            .unwrap()
        };
        let geom = layout();
        let (mut owners, mut listeners) = (vec![], vec![]);
        for (i, &id) in ids.iter().enumerate() {
            let owner =
                Arc::new(mk_pool(&paths[i]).offline_block_owner(
                    id,
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                ));
            owner
                .create_volume(vol, epoch, geom.shard_bytes(id).unwrap())
                .unwrap();
            owner.attach(vol, epoch, att).unwrap();
            let l = start_block(ServerConfig::loopback(0, TOKEN), owner, att.writer).unwrap();
            let c =
                Arc::new(BlockClient::with_config(ClientConfig::new(l.address(), TOKEN)).unwrap());
            owners.push((
                id,
                BlockRoute {
                    owner_epoch: epoch,
                    owner: c,
                },
            ));
            listeners.push(l);
        }
        let map = Arc::new(OwnerMap::new(5, owners).unwrap());
        let fe = BlockFrontend::new(layout(), map.clone(), att).unwrap();
        let mut data = vec![0x27; SECTOR_BYTES * 4];
        data[SECTOR_BYTES * 2..].fill(0xa1);
        fe.write_and_flush(0, &data).unwrap();
        let wrong = BlockFrontend::new(
            layout(),
            map.clone(),
            Attachment {
                generation: 1,
                writer: [8; 16],
            },
        )
        .unwrap();
        assert!(matches!(
            wrong.write(0, &vec![0; SECTOR_BYTES]),
            Err(Error::Unauthorized)
        ));
        let mut out = vec![0; data.len()];
        fe.read(0, &mut out).unwrap();
        assert_eq!(out, data);
        drop((fe, wrong, map));
        for l in listeners {
            l.shutdown().unwrap();
        }
        for (i, &id) in ids.iter().enumerate() {
            let mut local = vec![0; SECTOR_BYTES * 2];
            Pool::open(&[paths[i].clone()], volume::Limits::default())
                .unwrap()
                .offline_block_owner(id, contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .read(
                    Access {
                        volume: vol,
                        shard: id,
                        owner_epoch: epoch,
                        attachment: att,
                    },
                    0,
                    &mut local,
                )
                .unwrap();
            assert_eq!(local, data[i * SECTOR_BYTES * 2..][..SECTOR_BYTES * 2]);
        }

        // Combined write_and_flush reports OutcomeUnknown when flush fails after write.
        struct FailFlush(AtomicBool, AtomicBool, bool);
        impl BlockOwner for FailFlush {
            fn read(&self, _: Access, _: u64, _: &mut [u8]) -> Result<()> {
                unreachable!()
            }
            fn write(&self, _: Access, _: u64, _: &[u8]) -> Result<()> {
                self.0.store(true, Ordering::Relaxed);
                Ok(())
            }
            fn discard(&self, _: Access, _: u64, _: usize) -> Result<()> {
                unreachable!()
            }
            fn flush(&self, _: Access) -> Result<()> {
                assert!(self.0.load(Ordering::Relaxed));
                if self.1.load(Ordering::Relaxed) {
                    Err(Error::Unauthorized)
                } else {
                    Ok(())
                }
            }
            fn coalesces_sector_writes(&self) -> bool {
                self.2
            }
        }
        let access = Access {
            volume: VolumeId([1; 16]),
            shard: ShardId(0),
            owner_epoch: OwnerEpoch(1),
            attachment: Attachment {
                generation: 1,
                writer: [8; 16],
            },
        };
        for buffered in [false, true] {
            let owner = Arc::new(FailFlush(
                AtomicBool::new(false),
                AtomicBool::new(true),
                buffered,
            ));
            let charged = Arc::new(AtomicUsize::new(0));
            let mut cfg = ServerConfig::loopback(0, TOKEN);
            let req = charged.clone();
            cfg.memory_reserve = Some(Arc::new(move |b| {
                req.fetch_max(b, Ordering::Relaxed);
                if b > 2 * SECTOR_BYTES {
                    Err(Error::ResourceExhausted("budget".into()))
                } else {
                    Ok(Box::new(()))
                }
            }));
            let l = start_block(cfg, owner.clone(), [8; 16]).unwrap();
            let c = BlockClient::with_config(ClientConfig::new(l.address(), TOKEN)).unwrap();
            assert!(matches!(
                c.write_and_flush(access, 0, &[9; SECTOR_BYTES]),
                Err(Error::OutcomeUnknown(_))
            ));
            assert!(
                owner.0.load(Ordering::Relaxed)
                    && charged.load(Ordering::Relaxed) == SECTOR_BYTES + 75
            );
            owner.1.store(false, Ordering::Relaxed);
            c.write_and_flush(access, 0, &[9; SECTOR_BYTES]).unwrap();
            l.shutdown().unwrap();
        }
    }
}

#[test]
fn object_owner_enforces_epoch_payload_budget_and_activation_auth() -> Result<()> {
    fn send_status(
        addr: SocketAddr,
        route: &str,
        extra: &[(&str, &str)],
        decl: u64,
    ) -> Result<u16> {
        let mut hdrs = vec![
            ("content-type", "application/x-gamja-rpc".into()),
            ("authorization", format!("Bearer {TOKEN}")),
        ];
        hdrs.extend(extra.iter().map(|(k, v)| (*k, (*v).into())));
        let mut hb = (route.len() as u16).to_be_bytes().to_vec();
        hb.extend_from_slice(route.as_bytes());
        hb.push(1);
        hb.extend_from_slice(&decl.to_be_bytes());
        hb.push(hdrs.len() as u8);
        for (k, v) in &hdrs {
            hb.extend_from_slice(&(k.len() as u16).to_be_bytes());
            hb.extend_from_slice(k.as_bytes());
            hb.extend_from_slice(&(v.len() as u16).to_be_bytes());
            hb.extend_from_slice(v.as_bytes());
        }
        let mut pl = (hb.len() as u32).to_be_bytes().to_vec();
        pl.extend_from_slice(&hb);
        let mut fh = [0u8; 16];
        fh[0..4].copy_from_slice(b"GJR1");
        (fh[4], fh[5]) = (1, 0x23);
        fh[6..10].copy_from_slice(&1u32.to_be_bytes());
        fh[10..14].copy_from_slice(&(pl.len() as u32).to_be_bytes());
        fh[14..16].copy_from_slice(&1024u16.to_be_bytes());
        let mut s = TcpStream::connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        s.write_all(&fh)?;
        s.write_all(&pl)?;
        let mut rh = [0u8; 16];
        // Early rejection drops the pending ingress queue and advertises
        // connection credit, which may precede the stream's error response.
        loop {
            s.read_exact(&mut rh)?;
            assert_eq!(&rh[..4], &fh[..4], "response frame magic");
            if rh[4] != 0x20 {
                break;
            }
            // Credit-only frames have P0, no opcode, stream id or payload.
            assert_eq!(&rh[5..14], &[0; 9], "credit frame envelope");
        }
        // Require the P1 error response for this request, with or without FIN.
        assert_eq!(rh[4] & !0x10, 0x0d, "error response flags");
        assert_eq!(&rh[5..10], &fh[5..10], "response opcode and stream");
        let mut rp = vec![0u8; u32::from_be_bytes(rh[10..14].try_into().unwrap()) as usize];
        s.read_exact(&mut rp)?;
        assert!(rp.len() >= 5, "missing response head");
        let head_len = u16::from_be_bytes([rp[0], rp[1]]) as usize;
        assert!(
            (3..=rp.len() - 2).contains(&head_len),
            "response head length"
        );
        Ok(u16::from_be_bytes([rp[2], rp[3]]))
    }

    let work = tempfile::tempdir()?;
    let path = work.path().join("owner");
    let pool = mk_pool(&path);
    let (owner, epoch, digest, ds) = (pool.offline_user_objects(), 7, [42; 32], DatasetId(7));
    assert!(matches!(
        start_objects(ServerConfig::loopback(0, TOKEN), owner.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    (cfg.max_stream_bytes, cfg.object_activation_digest) = (4, Some(digest));
    let l = start_objects(cfg, owner.clone(), epoch)?;
    let ccfg = ClientConfig::new(l.address(), TOKEN);
    assert!(matches!(
        ObjectClient::with_config(ccfg.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    for route in [
        "/v1/objects",
        "/v1/objects/read",
        "/v1/objects/write",
        "/v1/objects/activation",
    ] {
        for (hdrs, exp) in [
            (&[][..], 400u16),
            (&[(contracts::headers::OWNER_EPOCH, "0")][..], 400),
            (
                &[
                    (contracts::headers::OWNER_EPOCH, "7"),
                    (contracts::headers::OWNER_EPOCH, "7"),
                ][..],
                400,
            ),
            (&[(contracts::headers::OWNER_EPOCH, "6")][..], 409),
        ] {
            assert_eq!(send_status(l.address(), route, hdrs, 65536)?, exp);
        }
    }
    assert_eq!(
        send_status(
            l.address(),
            "/v1/objects/activation",
            &[(contracts::headers::OWNER_EPOCH, "7")],
            65536
        )?,
        400
    );

    let (cur, stale) = (
        ObjectClient::with_config(ccfg.clone(), epoch)?,
        ObjectClient::with_config(ccfg, epoch - 1)?,
    );
    let unauth = ObjectClient::with_config(
        ClientConfig::new(l.address(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        epoch,
    )?;
    assert!(
        cur.activation_digest()? == Some(digest)
            && matches!(stale.activation_digest(), Err(Error::Conflict(_)))
            && matches!(unauth.activation_digest(), Err(Error::Unauthorized))
    );
    assert!(matches!(
        cur.put_object_bytes(ds, "too-large", b"12345", ObjectCondition::Missing, &[]),
        Err(Error::ResourceExhausted(_))
    ));
    let exact = cur
        .put_object_bytes(ds, "exact", b"1234", ObjectCondition::Missing, &[])?
        .into_info();
    assert!(
        exact.size == 4
            && matches!(stale.head_object(ds, "exact"), Err(Error::Conflict(_)))
            && matches!(
                stale.delete_object(ds, "exact", ObjectCondition::Version(exact.version)),
                Err(Error::Conflict(_))
            )
    );
    l.shutdown()?;
    drop((owner, pool));

    let mut out = vec![];
    Pool::open(&[path], volume::Limits::default())?
        .offline_user_objects()
        .get_range(&exact, 0, exact.size, &mut out)?;
    assert_eq!(out, b"1234");
    Ok(())
}
