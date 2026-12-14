#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use contracts::{
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort},
    security_shield::QuarantinedPrincipal,
    table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, TablePort,
        platform_specs::shield_quarantine_spec,
    },
    test_support::{MemFiles, MemTable},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionId,
        ProjectionMode, ProjectionPort, ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use gamja_gw_nfs::{
    NfsGatewayConfig, NfsGatewayNode, ProjectionMountContext, config::BootstrapSettings,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use nfs::{
    filesystem::routing::EXPORT_ROOT,
    wire::{EXIST, ROFS},
};
use nfs_v4::{
    ArgOp, AttrRequest, CompoundArgs, CompoundRes, CreateMode4, CreateType4, Fattr4, OpenClaim4,
    OpenFlag4, OpenOwner4, ResOpData,
};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, FilesServices, MultiplexServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, start_multiplex_tls,
};

struct TestMtls {
    _dir: tempfile::TempDir,
    ca: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    client_tls_dir: std::path::PathBuf,
}

fn test_mtls() -> Result<TestMtls> {
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-nfs-int-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca_auth.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayNfs, "gw-nfs-1")?;
    let client_tls_dir = dir.path().join("client-tls");
    write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    Ok(TestMtls {
        _dir: dir,
        ca,
        srv_cert,
        srv_key,
        client_tls_dir,
    })
}

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}

fn mem_files(dataset: u64) -> Arc<MemFiles> {
    Arc::new(
        MemFiles::new(dataset)
            .with_export_id([0x22; 16])
            .with_write_batch_limit(Some(8))
            .with_root_mode(0o777),
    )
}

fn mount_tables(mem: &Arc<MemTable>) -> TableServices {
    let mut svc = TableServices::new(Arc::clone(mem) as Arc<dyn TablePort>);
    svc.directory = Some(Arc::clone(mem) as Arc<dyn PartitionDirectoryPort>);
    svc.platform_ensure = Some(Arc::clone(mem) as Arc<dyn PlatformTableEnsurePort>);
    svc
}

struct MemCatalog(Vec<Container>);
impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
        fn enter(DatasetId) -> Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

type StoredProj = (ProjectionRef, BTreeMap<u64, ProjectedInode>);
#[derive(Default)]
struct ProjBacking {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projs: BTreeMap<ProjectionId, StoredProj>,
    reads: Vec<(u64, u64, u64)>,
}
#[derive(Default)]
struct MemProjectionPort(Mutex<ProjBacking>);
impl MemProjectionPort {
    fn put(&self, data: &[u8]) -> PreparedReceipt {
        let mut g = self.0.lock().unwrap();
        let h = *blake3::hash(data).as_bytes();
        g.chunks.insert(h, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128),
            content_hash: ChunkId(h),
            logical_bytes: data.len() as u64,
        }
    }
    fn reads(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().unwrap().reads.clone()
    }
}
impl ProjectionPort for MemProjectionPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        let s = &req.spec;
        let (dm, fm) = if s.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let mk = |inode, name: String, full_path, kind, size_bytes, mode, spans| ProjectedInode {
            inode,
            parent_inode: 1,
            name,
            full_path,
            kind,
            size_bytes,
            mode,
            mtime_secs: 1,
            spans,
        };
        let mut inodes = BTreeMap::from([(
            1,
            mk(
                1,
                "/".into(),
                "/".into(),
                ProjectedInodeKind::Directory,
                0,
                dm,
                vec![],
            ),
        )]);
        for (idx, e) in s.entries.iter().enumerate() {
            let id = idx as u64 + 2;
            let fp = format!("/{}", e.logical_path);
            inodes.insert(
                id,
                mk(
                    id,
                    e.logical_path.clone(),
                    fp,
                    ProjectedInodeKind::File,
                    e.size_bytes,
                    fm,
                    e.chunks.clone(),
                ),
            );
        }
        let pref = ProjectionRef {
            projection_id: s.projection_id.clone(),
            export_path: s.export_path.clone(),
            source: s.source.clone(),
            mode: s.mode.clone(),
            rbac: s.rbac.clone(),
            file_count: s.entries.len() as u64,
            dir_count: 1,
            total_bytes: s.entries.iter().map(|e| e.size_bytes).sum(),
            copied_bytes: 0,
            created_at_ms: 1,
        };
        self.0
            .lock()
            .unwrap()
            .projs
            .insert(s.projection_id.clone(), (pref.clone(), inodes));
        Ok(pref)
    }
    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projs
            .get(id)
            .ok_or(Error::NotFound)?
            .0
            .clone())
    }
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projs
            .values()
            .map(|x| x.0.clone())
            .collect())
    }
    fn getattr(&self, id: &ProjectionId, i: u64, p: &str, r: &[String]) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes.get(&i).cloned().ok_or(Error::NotFound)
    }
    fn lookup(
        &self,
        id: &ProjectionId,
        _: u64,
        n: &str,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes
            .values()
            .find(|x| x.name == n)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn readdir(
        &self,
        id: &ProjectionId,
        _: u64,
        p: &str,
        r: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        Ok(inodes.values().filter(|x| x.inode != 1).cloned().collect())
    }
    fn readdir_page(
        &self,
        id: &ProjectionId,
        dir: u64,
        after: Option<&str>,
        limit: usize,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedDirPage> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        let directory = inodes.get(&dir).cloned().ok_or(Error::NotFound)?;
        let mut entries: Vec<_> = inodes
            .values()
            .filter(|n| {
                n.inode != dir && n.parent_inode == dir && after.is_none_or(|a| n.name.as_str() > a)
            })
            .cloned()
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let eof = entries.len() <= limit;
        entries.truncate(limit);
        Ok(ProjectedDirPage {
            directory,
            entries,
            eof,
        })
    }
    fn read_range(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        len: u64,
        a: ProjectionActor<'_>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, false)?;
        let node = inodes.get(&i).ok_or(Error::NotFound)?.clone();
        let want = len.min(node.size_bytes.saturating_sub(off));
        let (end, mut cur) = (off + want, off);
        for sp in &node.spans {
            if sp.logical_offset + sp.length <= cur {
                continue;
            }
            if sp.logical_offset >= end {
                break;
            }
            let (s, e) = (
                cur.max(sp.logical_offset),
                end.min(sp.logical_offset + sp.length),
            );
            let (so, sl) = ((s - sp.logical_offset) as usize, (e - s) as usize);
            g.reads.push((sp.logical_offset, so as u64, sl as u64));
            let chunk = g.chunks.get(&sp.chunk_id).ok_or(Error::NotFound)?;
            out.write_all(&chunk[so..so + sl])?;
            cur = e;
        }
        Ok(want)
    }
    fn write_overlay(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        data: &[u8],
        a: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let node = inodes.get(&i).ok_or(Error::NotFound)?;
        let mut buf = vec![0u8; node.size_bytes.max(off + data.len() as u64) as usize];
        for s in &node.spans {
            if let Some(c) = g.chunks.get(&s.chunk_id) {
                buf[s.logical_offset as usize..s.logical_offset as usize + s.length as usize]
                    .copy_from_slice(&c[..s.length as usize]);
            }
        }
        buf[off as usize..off as usize + data.len()].copy_from_slice(data);
        let h = *blake3::hash(&buf).as_bytes();
        let rec = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128 + 2000),
            content_hash: ChunkId(h),
            logical_bytes: buf.len() as u64,
        };
        g.chunks.insert(h, buf);
        let n = g.projs.get_mut(id).unwrap().1.get_mut(&i).unwrap();
        (n.size_bytes, n.spans) = (
            rec.logical_bytes,
            vec![ProjectedChunkSpan::from_receipt(0, rec.logical_bytes, &rec)],
        );
        Ok(data.len() as u64)
    }
    stubs! {
        fn delete_projection(&DeleteProjectionReq) -> Result<()> = Ok(());
        fn create_overlay_file(&ProjectionId, u64, &str, u32, &str, &[String]) -> Result<ProjectedInode> = Err(Error::Unauthorized);
        fn mkdir_overlay(&ProjectionId, u64, &str, u32, &str, &[String]) -> Result<ProjectedInode> = Err(Error::Unauthorized);
        fn unlink_overlay(&ProjectionId, u64, &str, &str, &[String]) -> Result<()> = Ok(());
        fn rename_overlay(&ProjectionId, u64, &str, u64, &str, ProjectionActor<'_>) -> Result<()> = Ok(());
    }
}

fn sb(id: nfs_v4::Stateid4) -> [u8; 16] {
    let mut b = Vec::new();
    id.pack(&mut b).unwrap();
    b.try_into().unwrap()
}

struct Rpc(TcpStream, u32);
impl Rpc {
    fn connect(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Self(s, 0)
    }
    fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        self.1 += 1;
        let mut body = Vec::new();
        CompoundArgs {
            tag: String::new(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let mut call = Vec::new();
        let host = u32::from_be_bytes(*b"test");
        for w in [self.1, 0, 2, 100003, 4, 1, 1, 24, 0, 4, host, 0, 0, 0, 0, 0] {
            call.extend_from_slice(&w.to_be_bytes());
        }
        call.extend_from_slice(&body);
        self.0
            .write_all(&(0x8000_0000u32 | call.len() as u32).to_be_bytes())
            .unwrap();
        self.0.write_all(&call).unwrap();
        let mut hdr = [0u8; 4];
        self.0.read_exact(&mut hdr).unwrap();
        let mut resp = vec![0u8; (u32::from_be_bytes(hdr) & 0x7fff_ffff) as usize];
        self.0.read_exact(&mut resp).unwrap();
        CompoundRes::unpack(&mut &resp[24..]).unwrap().0
    }
    fn handshake(&mut self, id: &[u8]) -> u64 {
        let r = self.call(vec![ArgOp::Setclientid {
            client_verifier: [1u8; 8],
            client_id: id.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier: verifier,
        } = r.results[0].data
        else {
            panic!()
        };
        assert_eq!(
            self.call(vec![ArgOp::SetclientidConfirm { clientid, verifier }])
                .status,
            0
        );
        clientid
    }
    fn open_ok(
        &mut self,
        mut pfx: Vec<ArgOp>,
        cid: u64,
        owner: &[u8],
        name: &str,
        openhow: OpenFlag4,
    ) -> (Vec<u8>, [u8; 16]) {
        let idx = pfx.len();
        let share_access = if matches!(openhow, OpenFlag4::NoCreate) && owner == b"ro" {
            1
        } else {
            3
        };
        pfx.push(ArgOp::Open {
            seqid: 1,
            share_access,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: cid,
                owner: owner.to_vec(),
            },
            openhow,
            claim: OpenClaim4::Null(name.into()),
        });
        pfx.push(ArgOp::Getfh);
        let r = self.call(pfx);
        assert_eq!(r.status, 0, "{r:?}");
        let ResOpData::Open { stateid, .. } = r.results[idx].data else {
            panic!()
        };
        let ResOpData::Fh(fh) = r.results[idx + 1].data.clone() else {
            panic!()
        };
        let c = self.call(vec![
            ArgOp::Putfh(fh.clone()),
            ArgOp::OpenConfirm {
                stateid: sb(stateid),
                seqid: 2,
            },
        ]);
        let ResOpData::Stateid(ok) = c.results[1].data else {
            panic!()
        };
        (fh, sb(ok))
    }
}

fn gw_cfg(
    addr: SocketAddr,
    tls_dir: &std::path::Path,
    ds: u64,
    root: Option<u64>,
    peer: &str,
    metrics: bool,
) -> NfsGatewayConfig {
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    NfsGatewayConfig {
        bind: lo,
        metrics_bind: metrics.then_some(lo),
        state_dataset: ds,
        root_dataset: root,
        allowed_peers: vec![peer.into()],
        root_squash: false,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(addr.to_string()),
            tls_dir: Some(tls_dir.to_path_buf()),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        }),
        ..NfsGatewayConfig::default()
    }
}

#[test]
fn nfs_gateway_enforces_cidr_allowlist_and_serves_nfsv4_over_remote_agent() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "dataset-20".into(),
        id: "dataset-20".into(),
        dataset: 20,
        revision: 1,
        slot: 0,
        read_only: false,
        creation_token: None,
    };
    let mem_tables = Arc::new(MemTable::new());
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(20), mem_files(20)))
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    let gw = NfsGatewayNode::start(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            20,
            Some(20),
            "127.0.0.0/8",
            true,
        ),
        None,
    )?;

    let mut probe = TcpStream::connect(gw.metrics_addr().unwrap())?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut text = String::new();
    probe.read_to_string(&mut text)?;
    assert!(text.starts_with("HTTP/1.1 200"));

    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-test-client");
    let mut empty = nfs::wire::Encoder::default();
    empty.bitmap(0);
    empty.opaque(&[]);
    let how = OpenFlag4::Create {
        mode: CreateMode4::Unchecked,
        attrs: empty.bytes,
    };
    let (fh, st) = rpc.open_ok(vec![ArgOp::Putrootfh], cid, b"o1", "hello.txt", how);
    let rw = rpc.call(vec![
        ArgOp::Putfh(fh),
        ArgOp::Write {
            stateid: st,
            offset: 0,
            stable: 2,
            data: b"nfs-over-msa".to_vec(),
        },
        ArgOp::Read {
            stateid: st,
            offset: 0,
            count: 12,
        },
    ]);
    assert!(
        rw.status == 0
            && matches!(&rw.results[2].data, ResOpData::Read { data, .. } if data == b"nfs-over-msa")
    );
    let _handoff = gw.freeze_and_shutdown()?;

    let denied = NfsGatewayNode::start(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            20,
            Some(20),
            "10.250.0.0/16",
            false,
        ),
        None,
    )?;
    let mut blk = TcpStream::connect(denied.nfs_addr())?;
    blk.set_read_timeout(Some(Duration::from_secs(2)))?;
    assert_eq!(blk.read(&mut [0u8; 1]).unwrap_or(0), 0);
    denied.shutdown()?;
    agent.shutdown()?;
    Ok(())
}

#[test]
fn nfs_gateway_serves_proj_exports_with_chunk_range_cow_rbac_and_quarantine() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    let quarantine_tid = PlatformTableClient::from_unified(Arc::clone(&mem_tables))
        .ensure_table(&shield_quarantine_spec())?;
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_default(mem_files(30)))
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let proj = Arc::new(MemProjectionPort::default());
    let c0: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let c1: Vec<u8> = (0..4096).map(|i| ((i + 53) % 251) as u8).collect();
    let (r0, r1) = (proj.put(&c0), proj.put(&c1));
    let (ro_id, cow_id, sec_id) = (
        ProjectionId::parse("ro-weights")?,
        ProjectionId::parse("cow-weights")?,
        ProjectionId::parse("secret-weights")?,
    );
    let cow = ProjectionMode::CowBranchOverlay {
        branch_id: contracts::BranchId::parse("exp-nfs")?,
    };
    for (id, mode, owner) in [
        (&ro_id, ProjectionMode::ReadOnly, "alice"),
        (&cow_id, cow, "alice"),
        (&sec_id, ProjectionMode::ReadOnly, "other"),
    ] {
        let obj = contracts::unified_view::ProjectedSourceObject {
            logical_path: "model.safetensors".into(),
            size_bytes: 8192,
            chunks: vec![
                ProjectedChunkSpan::from_receipt(0, 4096, &r0),
                ProjectedChunkSpan::from_receipt(4096, 4096, &r1),
            ],
        };
        let rbac = ProjectionRbacScope {
            owner_principal: owner.into(),
            allowed_principals: vec![],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        };
        let source = ProjectionSource::OciRepositoryTag {
            repository: "m/q".into(),
            reference: "v1".into(),
        };
        proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: id.clone(),
            export_path: format!("/proj/{id}"),
            source,
            mode,
            rbac,
            entries: vec![obj],
        }))?;
    }

    let ctx = ProjectionMountContext::new(proj.clone(), "alice", vec![]);
    let gw = NfsGatewayNode::start_with_projections(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            30,
            None,
            "127.0.0.1/32",
            false,
        ),
        None,
        Some(ctx),
    )?;
    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-proj-client");

    let dir = rpc.call(vec![
        ArgOp::Putrootfh,
        ArgOp::Lookup("proj".into()),
        ArgOp::Getfh,
        ArgOp::Readdir {
            cookie: 0,
            cookieverf: 0,
            dircount: 4096,
            maxcount: 8192,
            attr_request: AttrRequest::empty(),
        },
    ]);
    let ResOpData::Fh(pfh) = dir.results[2].data.clone() else {
        panic!()
    };
    let ResOpData::Readdir { entries, .. } = &dir.results[3].data else {
        panic!()
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"ro-weights")
            && names.contains(&"cow-weights")
            && !names.contains(&"secret-weights")
    );
    assert_ne!(
        rpc.call(vec![
            ArgOp::Putfh(pfh.clone()),
            ArgOp::Lookup("secret-weights".into())
        ])
        .status,
        0
    );

    let (ro_fh, ro_st) = rpc.open_ok(
        vec![
            ArgOp::Putfh(pfh.clone()),
            ArgOp::Lookup("ro-weights".into()),
        ],
        cid,
        b"ro",
        "model.safetensors",
        OpenFlag4::NoCreate,
    );
    let rd = rpc.call(vec![
        ArgOp::Putfh(ro_fh.clone()),
        ArgOp::Read {
            stateid: ro_st,
            offset: 3900,
            count: 400,
        },
    ]);
    let ResOpData::Read { data, .. } = &rd.results[1].data else {
        panic!()
    };
    assert_eq!(
        (data.as_slice(), proj.reads()),
        (
            [&c0[3900..4096], &c1[0..204]].concat().as_slice(),
            vec![(0, 3900, 196), (4096, 0, 204)]
        )
    );
    assert_ne!(
        rpc.call(vec![
            ArgOp::Putfh(ro_fh),
            ArgOp::Write {
                stateid: ro_st,
                offset: 0,
                stable: 2,
                data: b"reject".to_vec()
            }
        ])
        .status,
        0
    );

    let (cow_fh, cow_st) = rpc.open_ok(
        vec![ArgOp::Putfh(pfh), ArgOp::Lookup("cow-weights".into())],
        cid,
        b"cow",
        "model.safetensors",
        OpenFlag4::NoCreate,
    );
    let rw = rpc.call(vec![
        ArgOp::Putfh(cow_fh.clone()),
        ArgOp::Write {
            stateid: cow_st,
            offset: 10,
            stable: 2,
            data: b"COW_OVERLAY".to_vec(),
        },
        ArgOp::Read {
            stateid: cow_st,
            offset: 10,
            count: 11,
        },
    ]);
    assert!(
        rw.status == 0
            && matches!(&rw.results[2].data, ResOpData::Read { data, .. } if data == b"COW_OVERLAY")
    );
    let mut ro_check = Vec::new();
    proj.read_range(
        &ro_id,
        2,
        10,
        11,
        ProjectionActor::new("alice", &[]),
        &mut ro_check,
    )?;
    assert_eq!(ro_check, &c0[10..21]);

    let q = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "alice".into(),
            reason: "ransomware".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 1,
        quarantined_by: "engine".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &q,
        None,
    )?)?;
    gw.sync_quarantine_now()?;
    assert!(gw.is_quarantined("alice"));
    let w_op = |d: &[u8]| ArgOp::Write {
        stateid: cow_st,
        offset: 0,
        stable: 2,
        data: d.to_vec(),
    };
    assert_eq!(
        rpc.call(vec![ArgOp::Putfh(cow_fh.clone()), w_op(b"LOCKED")])
            .status,
        1
    );
    assert!(gw.unquarantine_principal("alice").is_some());
    assert_eq!(rpc.call(vec![ArgOp::Putfh(cow_fh), w_op(b"OK")]).status, 0);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}

#[test]
fn projection_mountpoint_reserves_catalog_share_name() -> Result<()> {
    check_projection_mountpoint_collision(true)
}

#[test]
fn projection_mountpoint_reserves_root_export_child_name() -> Result<()> {
    check_projection_mountpoint_collision(false)
}

fn check_projection_mountpoint_collision(catalog_collision: bool) -> Result<()> {
    let root_files = mem_files(50);
    let backing_child = if catalog_collision {
        None
    } else {
        Some(root_files.create(
            EXPORT_ROOT,
            "proj",
            FileKind::Directory,
            &FileSetAttributes {
                mode: Some(0o777),
                ..Default::default()
            },
            None,
        )?)
    };
    let kept = root_files.create(
        EXPORT_ROOT,
        "kept",
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )?;
    let shares = if catalog_collision {
        vec![Container {
            kind: ContainerKind::Share,
            name: "proj".into(),
            id: "proj".into(),
            dataset: 51,
            revision: 1,
            slot: 1,
            read_only: false,
            creation_token: None,
        }]
    } else {
        Vec::new()
    };
    let svcs = MultiplexServices::default()
        .with_files(
            FilesServices::new()
                .with_dataset(DatasetId(50), root_files.clone())
                .with_dataset(DatasetId(51), mem_files(51)),
        )
        .with_table(mount_tables(&Arc::new(MemTable::new())))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(shares))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    let projection =
        ProjectionMountContext::new(Arc::new(MemProjectionPort::default()), "alice", vec![]);
    let gw = NfsGatewayNode::start_with_projections(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            50,
            Some(50),
            "127.0.0.1/32",
            false,
        ),
        None,
        Some(projection),
    )?;
    let mut rpc = Rpc::connect(gw.nfs_addr());

    let lookup = rpc.call(vec![
        ArgOp::Putrootfh,
        ArgOp::Lookup("proj".into()),
        ArgOp::Getattr(AttrRequest::shell_attrs()),
    ]);
    let ResOpData::Getattr(attrs) = &lookup.results.last().unwrap().data else {
        panic!("{lookup:?}");
    };
    assert_eq!(attrs.mode, Some(0o555));
    let projection_inode = attrs.fileid.unwrap();

    // Only one entry with FILEID fits in a 64-byte reply, so the client must resume by cookie.
    let readdir = |cookie, cookieverf| ArgOp::Readdir {
        cookie,
        cookieverf,
        dircount: 64,
        maxcount: 64,
        attr_request: AttrRequest {
            words: vec![1 << 20],
        },
    };
    let mut cookie = 0;
    let mut verifier = 0;
    for (name, inode, expected_eof) in [("kept", kept, false), ("proj", projection_inode, true)] {
        let listing = rpc.call(vec![ArgOp::Putrootfh, readdir(cookie, verifier)]);
        let ResOpData::Readdir {
            entries,
            cookieverf,
            eof,
        } = &listing.results.last().unwrap().data
        else {
            panic!("{listing:?}");
        };
        assert_eq!(entries.len(), 1, "{listing:?}");
        assert_eq!(entries[0].name, name);
        assert_eq!(entries[0].attrs.as_ref().unwrap().fileid, Some(inode));
        assert_eq!(*eof, expected_eof);
        cookie = entries[0].cookie;
        verifier = u64::from_be_bytes(*cookieverf);
    }
    let end = rpc.call(vec![ArgOp::Putrootfh, readdir(cookie, verifier)]);
    assert!(matches!(&end.results.last().unwrap().data,
        ResOpData::Readdir { entries, eof: true, .. } if entries.is_empty()));

    for (ops, status) in [
        (
            vec![
                ArgOp::Putrootfh,
                ArgOp::Create {
                    objtype: CreateType4::Dir,
                    objname: "proj".into(),
                    createattrs: Fattr4::default(),
                },
            ],
            EXIST,
        ),
        (
            vec![
                ArgOp::Putrootfh,
                ArgOp::Remove {
                    target: "proj".into(),
                },
            ],
            ROFS,
        ),
        (
            vec![
                ArgOp::Putrootfh,
                ArgOp::Savefh,
                ArgOp::Rename {
                    oldname: "proj".into(),
                    newname: "moved".into(),
                },
            ],
            ROFS,
        ),
        (
            vec![
                ArgOp::Putrootfh,
                ArgOp::Savefh,
                ArgOp::Rename {
                    oldname: "kept".into(),
                    newname: "proj".into(),
                },
            ],
            ROFS,
        ),
        (
            vec![
                ArgOp::Putrootfh,
                ArgOp::Lookup("kept".into()),
                ArgOp::Savefh,
                ArgOp::Putrootfh,
                ArgOp::Link {
                    newname: "proj".into(),
                },
            ],
            EXIST,
        ),
    ] {
        let response = rpc.call(ops);
        assert_eq!(response.status, status, "{response:?}");
    }
    assert_eq!(root_files.lookup(EXPORT_ROOT, "proj").ok(), backing_child);
    assert_eq!(root_files.lookup(EXPORT_ROOT, "kept")?, kept);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}

#[test]
fn nfs_gateway_enforces_quarantine_on_standard_shares_and_root_export() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    let quarantine_tid = PlatformTableClient::from_unified(Arc::clone(&mem_tables))
        .ensure_table(&shield_quarantine_spec())?;
    let team_share = Container {
        kind: ContainerKind::Share,
        name: "team-share".into(),
        id: "team-share".into(),
        dataset: 41,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let svcs = MultiplexServices::default()
        .with_files(
            FilesServices::new()
                .with_dataset(DatasetId(40), mem_files(40))
                .with_dataset(DatasetId(41), mem_files(41)),
        )
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![team_share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    let gw = NfsGatewayNode::start(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            40,
            Some(40),
            "127.0.0.0/8",
            false,
        ),
        None,
    )?;

    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-standard-quarantine");
    let mut empty = nfs::wire::Encoder::default();
    empty.bitmap(0);
    empty.opaque(&[]);
    let create_how = || OpenFlag4::Create {
        mode: CreateMode4::Unchecked,
        attrs: empty.bytes.clone(),
    };

    // Open a file on the standard catalog share (/team-share/notes.txt) and on root export (/root.txt).
    let (share_fh, share_st) = rpc.open_ok(
        vec![ArgOp::Putrootfh, ArgOp::Lookup("team-share".into())],
        cid,
        b"sh1",
        "notes.txt",
        create_how(),
    );
    let (root_fh, root_st) = rpc.open_ok(
        vec![ArgOp::Putrootfh],
        cid,
        b"rt1",
        "root.txt",
        create_how(),
    );
    let write_op = |stateid, data: &[u8]| ArgOp::Write {
        stateid,
        offset: 0,
        stable: 2,
        data: data.to_vec(),
    };
    let read_op = |stateid| ArgOp::Read {
        stateid,
        offset: 0,
        count: 16,
    };

    // 1. Before quarantine: writes & reads succeed on both standard share and root export.
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(share_fh.clone()),
            write_op(share_st, b"share-clean")
        ])
        .status,
        0
    );
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(root_fh.clone()),
            write_op(root_st, b"root-clean")
        ])
        .status,
        0
    );

    let set_quarantine = |principals: &[&str]| -> Result<()> {
        for key in ["nfs:share:team-share", gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL] {
            let _ = mem_tables.transact_write(
                &contracts::shield::delete_quarantine_record_transact(quarantine_tid, key),
            );
        }
        for p in principals {
            let rec = QuarantinedPrincipal {
                target: contracts::security_shield::QuarantineTarget {
                    principal_id: (*p).into(),
                    reason: "ransomware".into(),
                    worm_lock_id: None,
                },
                incident_id: "inc-std-1".into(),
                quarantined_at_ms: 1,
                quarantined_by: "engine".into(),
            };
            mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
                quarantine_tid,
                &rec,
                None,
            )?)?;
        }
        gw.sync_quarantine_now()
    };

    // 2. Quarantine standard share principal ("nfs:share:team-share"):
    //    writes fail with NFS4ERR_PERM (1), reads still work until block_reads is enabled.
    set_quarantine(&["nfs:share:team-share"])?;
    assert!(gw.is_quarantined("nfs:share:team-share"));
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(share_fh.clone()),
            write_op(share_st, b"blocked")
        ])
        .status,
        nfs::wire::PERM
    );
    assert_eq!(
        rpc.call(vec![ArgOp::Putfh(share_fh.clone()), read_op(share_st)])
            .status,
        0
    );
    // Root export is unaffected by share-specific quarantine.
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(root_fh.clone()),
            write_op(root_st, b"root-still-ok")
        ])
        .status,
        0
    );

    // 3. When block_reads() is true, reads on the quarantined standard share also return NFS4ERR_PERM.
    gw.set_quarantine_block_reads(true);
    assert_eq!(
        rpc.call(vec![ArgOp::Putfh(share_fh.clone()), read_op(share_st)])
            .status,
        nfs::wire::PERM
    );
    gw.set_quarantine_block_reads(false);

    // 4. Unquarantine restores standard share writes immediately.
    set_quarantine(&[])?;
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(share_fh.clone()),
            write_op(share_st, b"restored")
        ])
        .status,
        0
    );

    // 5. Gateway-wide default principal ("nfs:default") blocks BOTH root_files AND standard shares.
    set_quarantine(&[gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL])?;
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(root_fh.clone()),
            write_op(root_st, b"blocked-root")
        ])
        .status,
        nfs::wire::PERM
    );
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(share_fh.clone()),
            write_op(share_st, b"blocked-share")
        ])
        .status,
        nfs::wire::PERM
    );
    set_quarantine(&[])?;
    assert_eq!(
        rpc.call(vec![ArgOp::Putfh(root_fh), write_op(root_st, b"root-ok")])
            .status,
        0
    );
    assert_eq!(
        rpc.call(vec![
            ArgOp::Putfh(share_fh),
            write_op(share_st, b"share-ok")
        ])
        .status,
        0
    );

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}

struct FailingShieldTable {
    inner: Arc<MemTable>,
    shield_table_id: contracts::table::TableId,
    fail_queries: std::sync::atomic::AtomicBool,
}

impl contracts::test_support::TestTablePort for FailingShieldTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(self.inner.as_ref())
    }
    fn get_item(
        &self,
        req: &contracts::table::GetItemReq,
    ) -> Result<contracts::table::GetItemResp> {
        if req.table_id == self.shield_table_id
            && self.fail_queries.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::backend_message("simulated shield get_item outage"));
        }
        self.inner.get_item(req)
    }

    fn query(&self, req: &contracts::table::QueryReq) -> Result<contracts::table::QueryResp> {
        if req.table_id == self.shield_table_id
            && self.fail_queries.load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::backend_message("simulated shield query outage"));
        }
        self.inner.query(req)
    }
}
contracts::test_support::impl_table_port!(FailingShieldTable);

impl PartitionDirectoryPort for FailingShieldTable {
    fn get_table_schema(
        &self,
        table_id: contracts::table::TableId,
    ) -> Result<contracts::table::TableSchema> {
        self.inner.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(
        &self,
        name: &contracts::table::TableName,
    ) -> Result<contracts::table::TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }

    fn get_directory(
        &self,
        table_id: contracts::table::TableId,
    ) -> Result<contracts::table::PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }

    fn route_key(
        &self,
        table_id: contracts::table::TableId,
        pk_bytes: &[u8],
    ) -> Result<contracts::table::PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }

    fn is_platform_managed_table(&self, table_id: contracts::table::TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}

impl PlatformTableEnsurePort for FailingShieldTable {
    fn ensure_platform_tables(
        &self,
        req: &contracts::table::EnsurePlatformTablesRequest,
    ) -> Result<contracts::table::EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[test]
fn nfs_gateway_fails_closed_until_initial_security_sync_succeeds() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(mem_tables.clone());
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;

    // Seed a pre-existing quarantine record for `nfs:default` before gateway startup.
    let pre_quarantined = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL.into(),
            reason: "pre-startup-ransomware".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-startup-1".into(),
        quarantined_at_ms: 1,
        quarantined_by: "engine".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &pre_quarantined,
        None,
    )?)?;

    // Make shield-table queries fail during startup so the initial sync cannot succeed.
    let shield_table = Arc::new(FailingShieldTable {
        inner: mem_tables.clone(),
        shield_table_id: quarantine_tid,
        fail_queries: std::sync::atomic::AtomicBool::new(true),
    });
    let mut table_svc = TableServices::new(shield_table.clone() as Arc<dyn TablePort>);
    table_svc.directory = Some(shield_table.clone() as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(shield_table.clone() as Arc<dyn PlatformTableEnsurePort>);

    let root_files = mem_files(50);
    let existing_ino = root_files
        .create(
            contracts::files::ROOT_INODE,
            "existing.txt",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .unwrap();
    contracts::files::FilesWriteIoPort::write(&*root_files, existing_ino, 0, b"seed-data").unwrap();

    let share = Container {
        kind: ContainerKind::Share,
        name: "team-share".into(),
        id: "team-share".into(),
        dataset: 51,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let svcs = MultiplexServices::default()
        .with_files(
            FilesServices::new()
                .with_dataset(DatasetId(50), root_files)
                .with_dataset(DatasetId(51), mem_files(51)),
        )
        .with_table(table_svc)
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;

    let gw = NfsGatewayNode::start(
        gw_cfg(
            agent.address(),
            &mtls.client_tls_dir,
            50,
            Some(50),
            "127.0.0.0/8",
            false,
        ),
        None,
    )?;
    assert!(!gw.security_synced());

    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-startup-fail-closed");
    let mut empty = nfs::wire::Encoder::default();
    empty.bitmap(0);
    empty.opaque(&[]);
    let create_how = || OpenFlag4::Create {
        mode: CreateMode4::Unchecked,
        attrs: empty.bytes.clone(),
    };

    // 1. Before any sync succeeds, BOTH writes and reads MUST fail closed with NFS4ERR_PERM.
    let write_attempt = rpc.call(vec![
        ArgOp::Putrootfh,
        ArgOp::Open {
            seqid: 1,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: cid,
                owner: b"w1".to_vec(),
            },
            openhow: create_how(),
            claim: OpenClaim4::Null("blocked.txt".into()),
        },
    ]);
    assert_eq!(write_attempt.status, nfs::wire::PERM);

    let read_lookup_attempt =
        rpc.call(vec![ArgOp::Putrootfh, ArgOp::Lookup("existing.txt".into())]);
    assert_eq!(read_lookup_attempt.status, nfs::wire::PERM);

    let share_lookup_attempt = rpc.call(vec![ArgOp::Putrootfh, ArgOp::Lookup("team-share".into())]);
    assert_eq!(share_lookup_attempt.status, nfs::wire::PERM);

    // 2. Restore shield table and complete the first sync: pre-quarantined `nfs:default`
    //    is now enforced (writes remain rejected, non-blocked reads succeed).
    shield_table
        .fail_queries
        .store(false, std::sync::atomic::Ordering::Release);
    gw.sync_quarantine_now()?;
    assert!(gw.security_synced());
    assert!(gw.is_quarantined(gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL));

    let still_blocked_write = rpc.call(vec![
        ArgOp::Putrootfh,
        ArgOp::Open {
            seqid: 2,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: cid,
                owner: b"w2".to_vec(),
            },
            openhow: create_how(),
            claim: OpenClaim4::Null("still-blocked.txt".into()),
        },
    ]);
    assert_eq!(still_blocked_write.status, nfs::wire::PERM);

    let (existing_fh, existing_st) = rpc.open_ok(
        vec![ArgOp::Putrootfh],
        cid,
        b"ro",
        "existing.txt",
        OpenFlag4::NoCreate,
    );
    let read_res = rpc.call(vec![
        ArgOp::Putfh(existing_fh),
        ArgOp::Read {
            stateid: existing_st,
            offset: 0,
            count: 16,
        },
    ]);
    assert_eq!(read_res.status, 0);

    // 3. Unquarantine `nfs:default` and sync: writes recover immediately.
    mem_tables.transact_write(&contracts::shield::delete_quarantine_record_transact(
        quarantine_tid,
        gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL,
    ))?;
    gw.sync_quarantine_now()?;
    assert!(!gw.is_quarantined(gamja_gw_nfs::DEFAULT_NFS_PRINCIPAL));

    let (new_fh, new_st) = rpc.open_ok(
        vec![ArgOp::Putrootfh],
        cid,
        b"w3",
        "allowed.txt",
        create_how(),
    );
    let write_res = rpc.call(vec![
        ArgOp::Putfh(new_fh),
        ArgOp::Write {
            stateid: new_st,
            offset: 0,
            stable: 2,
            data: b"recovered".to_vec(),
        },
    ]);
    assert_eq!(write_res.status, 0);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}
