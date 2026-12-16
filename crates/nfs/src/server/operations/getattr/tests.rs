use super::*;
use crate::{
    rpc::Principal,
    server::{operations, pair::tests::Fixture},
    wire::*,
};
use std::sync::atomic::Ordering;

fn reset(f: &Fixture) {
    for c in [&f.fs.getattr_calls, &f.fs.fsid_calls, &f.fs.export_calls] {
        c.store(0, Ordering::Relaxed);
    }
}

#[test]
fn lazy_attrs_identity_generation_and_unrequested_fsid_error_handling() {
    let f = Fixture::new(true);
    let attrs = f.fs.getattr_raw(f.inode);
    for req in [(1 << 3) | (1 << 4) | (1 << 52) | (1 << 53), 1 << 63] {
        assert_eq!(
            attributes::encode(req, &attrs, &[1; 32], [2; 16], 90, 65536)
                .unwrap()
                .bytes,
            attributes::encode(req, &attrs, &[], [0; 16], 90, 65536)
                .unwrap()
                .bytes,
        );
    }

    reset(&f);
    let (cur, cfg) = (Some((f.inode, 1)), &f.server.shared.config);
    {
        let st = f.server.shared.state.lock();
        let mut cached = None;
        encode(
            1 << 4,
            cur,
            f.fs.as_ref(),
            (&*st).into(),
            cfg,
            Some(&mut cached),
        )
        .unwrap();
        assert_eq!(
            (
                f.fs.getattr_calls.load(Ordering::Relaxed),
                f.fs.fsid_calls.load(Ordering::Relaxed),
                f.fs.export_calls.load(Ordering::Relaxed)
            ),
            (1, 0, 0)
        );
        assert!(cached.as_ref().unwrap().handle.is_none());

        let expected = operations::handle((f.inode, 1), &st, f.fs.export_id_raw());
        for _ in 0..2 {
            let r = encode(
                1 << 19,
                cur,
                f.fs.as_ref(),
                (&*st).into(),
                cfg,
                Some(&mut cached),
            )
            .unwrap();
            let mut d = Decoder::new(&r.bytes);
            assert_eq!(d.bitmap().unwrap(), 1 << 19);
            let mut v = Decoder::new(d.opaque(1024).unwrap());
            assert_eq!(v.opaque(128).unwrap(), expected);
            v.finish().unwrap();
            d.finish().unwrap();
        }
        assert_eq!(f.fs.export_calls.load(Ordering::Relaxed), 1);

        f.fs.fsid_failures.store(1, Ordering::Relaxed);
        assert_eq!(
            encode(
                1 << 8,
                cur,
                f.fs.as_ref(),
                (&*st).into(),
                cfg,
                Some(&mut cached)
            )
            .unwrap_err(),
            NfsError(IO)
        );
        assert!(cached.as_ref().unwrap().fsid.is_none());
        for _ in 0..2 {
            encode(
                1 << 8,
                cur,
                f.fs.as_ref(),
                (&*st).into(),
                cfg,
                Some(&mut cached),
            )
            .unwrap();
        }
        assert_eq!(
            (
                f.fs.fsid_calls.load(Ordering::Relaxed),
                f.fs.getattr_calls.load(Ordering::Relaxed)
            ),
            (2, 1)
        );

        reset(&f);
        f.fs.getattr_failures.store(1, Ordering::Relaxed);
        let mut rc = None;
        assert!(
            encode(
                1 << 4,
                cur,
                f.fs.as_ref(),
                (&*st).into(),
                cfg,
                Some(&mut rc)
            )
            .unwrap_err()
                == NfsError(IO)
                && rc.is_none()
        );
        for _ in 0..2 {
            encode(
                1 << 4,
                cur,
                f.fs.as_ref(),
                (&*st).into(),
                cfg,
                Some(&mut rc),
            )
            .unwrap();
        }
        assert_eq!(f.fs.getattr_calls.load(Ordering::Relaxed), 2);
    }

    // Normal GETATTR/VERIFY/NVERIFY/READDIR & invalid bitmaps ignore unrequested fsid errors; stale gen checked.
    reset(&f);
    f.fs.fsid_failures.store(usize::MAX, Ordering::Relaxed);
    let mut st = f.server.shared.state.lock();
    let p = Principal {
        uid: 1000,
        gid: 1000,
        groups: vec![],
    };
    let mut exec = |op, bytes: &[u8], inode| {
        operations::execute(
            op,
            &mut Decoder::new(bytes),
            &mut Some((inode, 1)),
            &mut None,
            &mut operations::Context {
                principal: &p,
                state: operations::StateAccess::ReadWrite(&mut st),
                fs: f.fs.as_ref(),
                config: cfg,
                trace: None,
            },
        )
    };
    for (op, expected) in [(9, OK), (37, OK), (17, SAME)] {
        let mut req = Encoder::default();
        req.bitmap(1 << 4);
        if op != 9 {
            req.opaque(&0u64.to_be_bytes());
        }
        assert_eq!(
            exec(op, &req.bytes, f.inode).err().map_or(OK, |e| e.status),
            expected
        );
    }
    let mut rd = Encoder::default();
    rd.u64(0);
    rd.fixed(&[0; 8]);
    rd.u32(4096);
    rd.u32(4096);
    rd.bitmap(1 << 4);
    assert!(exec(26, &rd.bytes, 1).is_ok() && f.fs.fsid_calls.load(Ordering::Relaxed) == 0);
    for (op, bits, exp) in [
        (9, 1 << 63, OK),
        (37, 1 << 63, ATTRNOTSUPP),
        (9, 1 << 48, INVAL),
        (9, (1 << 48) | (1 << 8), IO),
    ] {
        let mut req = Encoder::default();
        req.bitmap(bits);
        if op == 37 {
            req.opaque(&[]);
        }
        assert_eq!(
            exec(op, &req.bytes, f.inode).err().map_or(OK, |e| e.status),
            exp
        );
    }
    assert_eq!(
        (
            f.fs.fsid_calls.load(Ordering::Relaxed),
            f.fs.export_calls.load(Ordering::Relaxed)
        ),
        (1, 0)
    );
    f.fs.set_generation(f.inode, 2);
    assert_eq!(
        encode(1 << 19, cur, f.fs.as_ref(), (&*st).into(), cfg, None).unwrap_err(),
        NfsError(STALE)
    );
    assert_eq!(f.fs.export_calls.load(Ordering::Relaxed), 0);
}
