use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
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
            let owner = Arc::new(mk_pool(&paths[i]).offline_block_owner(id));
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
                .offline_block_owner(id)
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
    fn send_raw(
        addr: SocketAddr,
        route: &str,
        extra: &[(&str, &str)],
        decl: u64,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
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
        pl.extend_from_slice(body);
        let mut fh = [0u8; 16];
        fh[0..4].copy_from_slice(b"GJR1");
        (fh[4], fh[5]) = (if body.is_empty() && decl > 0 { 1 } else { 0x11 }, 0x23);
        fh[6..10].copy_from_slice(&1u32.to_be_bytes());
        fh[10..14].copy_from_slice(&(pl.len() as u32).to_be_bytes());
        fh[14..16].copy_from_slice(&1024u16.to_be_bytes());
        let mut s = TcpStream::connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        s.write_all(&fh)?;
        s.write_all(&pl)?;
        let (mut rh, mut status, mut out) = ([0u8; 16], 0u16, Vec::new());
        loop {
            s.read_exact(&mut rh)?;
            assert_eq!(&rh[..4], &fh[..4], "response frame magic");
            if rh[4] == 0x20 {
                assert_eq!(&rh[5..14], &[0; 9], "credit frame envelope");
                continue;
            }
            assert_eq!(&rh[5..10], &fh[5..10], "response opcode and stream");
            let mut rp = vec![0u8; u32::from_be_bytes(rh[10..14].try_into().unwrap()) as usize];
            s.read_exact(&mut rp)?;
            if status == 0 {
                let hl = u16::from_be_bytes([rp[0], rp[1]]) as usize;
                assert!((3..=rp.len() - 2).contains(&hl), "response head length");
                status = u16::from_be_bytes([rp[2], rp[3]]);
                out.extend_from_slice(&rp[2 + hl..]);
            } else {
                out.extend_from_slice(&rp);
            }
            if rh[4] & 0x10 != 0 {
                return Ok((status, out));
            }
        }
    }

    let work = tempfile::tempdir()?;
    let path = work.path().join("owner");
    let pool = mk_pool(&path);
    let (owner, epoch, digest, ds) = (pool.offline_user_objects(), 7, [42; 32], DatasetId(7));
    assert!(matches!(
        start_objects(ServerConfig::loopback(0, TOKEN), owner.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    let (held, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    struct Lease(Arc<AtomicUsize>, usize);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::AcqRel);
        }
    }
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    (cfg.max_stream_bytes, cfg.object_activation_digest) = (4, Some(digest));
    let (h, p) = (held.clone(), peak.clone());
    cfg.memory_reserve = Some(Arc::new(move |b| {
        let cur = h.fetch_add(b, Ordering::AcqRel) + b;
        if cur > 8 << 20 {
            h.fetch_sub(b, Ordering::AcqRel);
            return Err(Error::ResourceExhausted("budget".into()));
        }
        p.fetch_max(cur, Ordering::AcqRel);
        Ok(Box::new(Lease(h.clone(), b)))
    }));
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
            assert_eq!(send_raw(l.address(), route, hdrs, 65536, &[])?.0, exp);
        }
    }
    assert_eq!(
        send_raw(
            l.address(),
            "/v1/objects/activation",
            &[(contracts::headers::OWNER_EPOCH, "7")],
            65536,
            &[],
        )?
        .0,
        400
    );

    let (cur, stale) = (
        ObjectClient::with_config(ccfg.clone(), epoch)?,
        ObjectClient::with_config(ccfg.clone(), epoch - 1)?,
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
    type Gate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    struct StepReader(bool, bool, Option<std::time::Instant>, Option<Gate>);
    impl Read for StepReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.0 {
                self.0 = true;
                buf[..2].copy_from_slice(b"12");
                return Ok(2);
            }
            if let Some((tx, rx)) = self.3.take() {
                tx.send(()).unwrap();
                let _ = rx.recv_timeout(Duration::from_secs(2));
                buf[..2].copy_from_slice(b"34");
                return Ok(2);
            }
            if self.1 {
                self.2 = Some(std::time::Instant::now());
                return Err(std::io::Error::other("reader boom"));
            }
            Ok(0)
        }
    }
    let ms = ObjectCondition::Missing;
    let lim = Duration::from_millis(500);
    for (tag, dl) in [
        ("1s", Duration::from_secs(1)),
        ("2s", Duration::from_secs(2)),
    ] {
        let mut lc = ccfg.clone();
        (lc.max_stream_bytes, lc.timeout) = (4, dl);
        let sc = ObjectClient::with_config(lc, epoch)?;
        let ((rtx, rrx), (gtx, grx)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
        let ccli = sc.clone();
        let conc = std::thread::spawn(move || {
            let mut r = StepReader(false, false, None, Some((rtx, grx)));
            ccli.put_object(ds, &format!("conc-{tag}"), &mut r, ms, &[])
        });
        rrx.recv().unwrap();
        let (mut sr, t0) = (
            StepReader(false, true, None, None),
            std::time::Instant::now(),
        );
        let e5 = sc.put_object(ds, &format!("s5-{tag}"), &mut &b"12345"[..], ms, &[]);
        let d5 = t0.elapsed();
        let ef = sc.put_object(ds, &format!("sf-{tag}"), &mut sr, ms, &[]);
        let df = sr.2.unwrap().elapsed();
        let s4 = sc.put_object(ds, &format!("s4-{tag}"), &mut &b"1234"[..], ms, &[]);
        gtx.send(()).unwrap();
        let c4 = conc.join().unwrap()?;
        assert!(
            matches!(e5, Err(Error::ResourceExhausted(_))) && d5 < lim,
            "{tag}: {e5:?} {d5:?}"
        );
        assert!(
            matches!(ef, Err(Error::Io(_))) && df < lim,
            "{tag}: {ef:?} {df:?}"
        );
        assert!(s4?.into_info().size == 4 && c4.into_info().size == 4);
        assert!(matches!(
            cur.head_object(ds, &format!("s5-{tag}")),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            cur.head_object(ds, &format!("sf-{tag}")),
            Err(Error::NotFound)
        ));
    }
    assert!(matches!(
        stale.put_object(ds, "rej", &mut &b"1234"[..], ms, &[]),
        Err(Error::Conflict(_))
    ));
    let exact = cur
        .put_object_bytes(ds, "exact", b"1234", ObjectCondition::Missing, &[])?
        .into_info();
    // Verify wire flags on a constrained loopback mux peer: 1 FIN/0 resets on success, 1 reset on failure.
    {
        let (ch, to) = (std::sync::mpsc::channel, Duration::from_secs(2));
        let ln = std::net::TcpListener::bind("127.0.0.1:0")?;
        let (waddr, (stx, srx), (etx, erx), (ctx, crx)) = (ln.local_addr()?, ch(), ch(), ch());
        let (oe, ab) = (
            model::encode_publication_result(&exact)?,
            b"\x00\x03\x00\xc8\x00GJRPCRSP\x01\x00\x00\x00",
        );
        let ob = [&ab[..16], &(oe.len() as u32).to_le_bytes(), &oe].concat();
        let peer = std::thread::spawn(move || {
            let (mut s, _) = ln.accept().unwrap();
            let _ = s.set_read_timeout(Some(to));
            let wf = |s: &mut TcpStream, fl, op, sid: u32, b: &[u8]| {
                let mut h = *b"GJR1\0\0\0\0\0\0\0\0\0\0\x00\x01"; // 4 KiB window
                (h[4], h[5]) = (fl, op);
                h[6..10].copy_from_slice(&sid.to_be_bytes());
                h[10..14].copy_from_slice(&(b.len() as u32).to_be_bytes());
                let _ = s.write_all(&h).and_then(|_| s.write_all(b));
            };
            let mut seen = std::collections::BTreeMap::<u32, (u8, Vec<u8>)>::new();
            let (mut sib, mut ok_sid, mut n, mut h) = (None, 0u32, 0u8, [0u8; 16]);
            while s.read_exact(&mut h).is_ok() {
                let (fl, op, sid) = (h[4], h[5], u32::from_be_bytes(h[6..10].try_into().unwrap()));
                let mut pay = vec![0u8; u32::from_be_bytes(h[10..14].try_into().unwrap()) as usize];
                if !pay.is_empty() && s.read_exact(&mut pay).is_err() {
                    break;
                }
                if fl & 0x20 != 0 {
                    continue;
                }
                let fs = &mut seen.entry(sid).or_insert((op, vec![])).1;
                let first = fs.is_empty();
                fs.push(fl);
                if op == 0x26 && fl & 0x10 != 0 {
                    if sib.is_none() && ok_sid == 0 {
                        sib = Some(sid);
                        _ = stx.send(());
                    } else {
                        wf(&mut s, 0x15, op, sid, ab);
                    }
                    if n == 4 {
                        break;
                    }
                } else if op == 0x25 {
                    n += u8::from(first);
                    if n == 1 && fl == 0x11 {
                        ok_sid = sid;
                        wf(&mut s, 0x15, op, sid, &ob);
                        if let Some(ss) = sib.take() {
                            wf(&mut s, 0x15, 0x26, ss, ab);
                        }
                    } else if n == 2 && first {
                        wf(&mut s, 0x1d, op, sid, &[0, 3, 1, 145, 0]);
                    } else if n == 2 && fl == 0x19 {
                        _ = etx.send(());
                    } else if n == 4 && fl == 0x19 {
                        _ = ctx.send(());
                    }
                }
            }
            (seen, ok_sid)
        });
        let mut wcfg = ClientConfig::new(waddr, TOKEN);
        wcfg.timeout = Duration::from_millis(250);
        let wc = ObjectClient::with_config(wcfg, epoch)?;
        let sc = wc.clone();
        let st = std::thread::spawn(move || sc.activation_digest());
        srx.recv_timeout(to).unwrap();
        let ((d1, _r1), (d2, _r2)) = (ch(), ch());
        let put = |k, r: &mut dyn Read| wc.put_object(ds, k, r, ms, &[]);
        let mut okr = StepReader(false, false, None, Some(ch()));
        assert_eq!(put("exact", &mut okr)?.into_info().size, 4);
        assert!(st.join().unwrap()?.is_none() && wc.activation_digest()?.is_none());
        let ee = put("e", &mut StepReader(false, false, None, Some((d1, erx))));
        let mut sr = StepReader(false, true, None, None);
        let ef = put("f", &mut sr);
        let ec = put("c", &mut StepReader(false, false, None, Some((d2, crx))));
        assert!(matches!(ee, Err(Error::Unauthorized)) && matches!(ef, Err(Error::Io(_))));
        assert!(matches!(ec, Err(Error::OutcomeUnknown(_))) && sr.2.unwrap().elapsed() < lim);
        assert!(wc.activation_digest()?.is_none()); // Ends the peer, after all frames above.
        let (mut seen, ok_sid) = peer.join().unwrap();
        assert_eq!(seen.remove(&ok_sid).unwrap().1, [0x01, 0x01, 0x01, 0x11]);
        let mut bad = 0;
        for (_, fs) in seen.into_values().filter(|(o, _)| *o == 0x25) {
            bad += 1;
            assert!(fs.iter().filter(|&&f| f == 0x19).count() == 1 && !fs.contains(&0x11));
        }
        assert_eq!(bad, 3);
    }
    assert!(
        exact.size == 4
            && matches!(stale.head_object(ds, "exact"), Err(Error::Conflict(_)))
            && matches!(
                stale.delete_object(ds, "exact", ObjectCondition::Version(exact.version)),
                Err(Error::Conflict(_))
            )
    );
    let ep = [(contracts::headers::OWNER_EPOCH, "7")];
    let ok = b"GJRPCRSP\x01\x00\x00".as_slice();
    let send = |r, b: &[u8]| send_raw(l.address(), r, &ep, b.len() as u64, b);
    let g = |c: u8, b: &[u8]| [b"GJRPCREQ\x01\x00".as_slice(), &[c], b].concat();
    let (db, l5, l6) = (ds.0.to_le_bytes(), 5u32.to_le_bytes(), 6u32.to_le_bytes());
    let hd = g(5, &[&db[..], &l5, b"exact"].concat());
    let ex = model::encode_publication_result(&exact)?;
    let exr = [ok, &(ex.len() as u32).to_le_bytes(), &ex].concat();
    let c = cur.probe_cloning()?.unwrap();
    let (dm, one, ms) = (
        c.domain_id,
        std::slice::from_ref(&exact),
        ObjectCondition::Missing,
    );
    let cr = [ok, &[1], &dm, &c.max_bytes.to_le_bytes()].concat();
    let pr = |k: &str, i| {
        let id = model::ChunkId([i; 32]);
        model::PublicationRequest {
            dataset_id: ds,
            key: k.into(),
            request_id: id,
            signature: id,
            condition: ms,
            application_metadata: vec![],
        }
    };
    let cl = cur.clone_object(dm, &exact, "cloned", ms, &[])?;
    let cp = cur.compose_objects(dm, one, "cp", ms, &[])?;
    let once = cur
        .put_object_once(&pr("once", 1), &mut &b"1234"[..])?
        .into_info();
    let co = cur.put_composed_once(&pr("co", 2), dm, one)?;
    let mut rb = vec![];
    cur.get_range(&exact, 0, 4, &mut rb)?;
    assert!(cl.size + cp.size + co.size == 12 && rb == b"1234");
    assert_eq!(cur.lookup_publication(&pr("once", 1))?, Some(once));
    let n0 = cur.list_objects(ds, "", None, 128)?.objects.len();
    let t0 = [hd.as_slice(), &[9]].concat();
    let t1 = g(25, &[0, 9]);
    let bad = (21_000u32).to_le_bytes();
    let ls = |n: u16| g(9, &[&db[..], &[0; 5], &n.to_le_bytes()].concat());
    let sr = |n: u16| g(25, &[&[2u8][..], &[0; 16], &n.to_le_bytes()].concat());
    for (r, b, s, w) in [
        ("/v1/objects", &hd[..], 200u16, Ok(exr.as_slice())),
        (
            "/v1/objects/clone",
            &g(25, &[0])[..],
            200,
            Ok(cr.as_slice()),
        ),
        ("/v1/objects", &hd[..hd.len() - 1], 400, Err("truncated")),
        ("/v1/objects", t0.as_slice(), 400, Err("trailing")),
        ("/v1/objects/clone", &hd[..], 400, Err("clone")),
        ("/v1/objects/read", &hd[..], 400, Err("range")),
        ("/v1/objects/write", &bad[..], 400, Err("oversized")),
        ("/v1/objects", &g(25, &[0])[..], 400, Err("unknown")),
        ("/v1/objects", &g(21, &[])[..], 400, Err("unknown")),
        ("/v1/objects", &ls(0)[..], 400, Err("list limit")),
        ("/v1/objects", &ls(129)[..], 400, Err("list limit")),
        ("/v1/objects/clone", t1.as_slice(), 400, Err("trailing")),
        ("/v1/objects/clone", &sr(0)[..], 400, Err("source count")),
        ("/v1/objects/clone", &sr(1)[..], 400, Err("truncated")),
        ("/v1/objects/clone", &sr(10_000)[..], 400, Err("truncated")),
        (
            "/v1/objects/clone",
            &sr(10_001)[..],
            400,
            Err("source count"),
        ),
    ] {
        let (got, m) = send(r, b)?;
        let ok_m = w.map_or_else(|e| String::from_utf8_lossy(&m).contains(e), |x| m == x);
        assert!(got == s && ok_m, "{r}: {got}");
    }
    assert!(
        cur.clone()
            .with_scope("tenant:denied")?
            .head_object(ds, "exact")
            .is_err()
    );
    assert!(matches!(
        stale.list_objects(ds, "", None, 1),
        Err(Error::Conflict(_))
    ));
    assert_eq!(cur.list_objects(ds, "", None, 128)?.objects.len(), n0);
    let rn = g(10, &[&db[..], &l6, b"cloned", &l5, b"moved"].concat());
    let dl = g(8, &[&db[..], &l5, b"moved", &[0]].concat());
    assert_eq!(send("/v1/objects", &rn)?, (200, ok.to_vec()));
    assert_eq!(send("/v1/objects", &dl)?, (200, ok.to_vec()));
    l.shutdown()?;
    assert!(held.load(Ordering::Acquire) == 0 && peak.load(Ordering::Acquire) <= 8 << 20);
    drop((owner, pool));

    let mut out = vec![];
    Pool::open(&[path], volume::Limits::default())?
        .offline_user_objects()
        .get_range(&exact, 0, exact.size, &mut out)?;
    assert_eq!(out, b"1234");
    Ok(())
}
