#![allow(clippy::disallowed_methods)]
use super::common::{TestCerts, mtls_addr};
use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, Relocation, RelocationChange,
        RelocationImport, SECTOR_BYTES, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use pki::{PeerRole, peer_writer_identity};
use pool::Pool;
use std::{
    fs,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use transport::{
    BlockAdminClient, BlockAdminPeer, BlockClient, ClientConfig, ServerConfig, start_block_tls,
};

const TOKEN: &str = "authorization-token-for-block-import-tests";
const SHARD: ShardId = ShardId(7);
const VOLUME: VolumeId = VolumeId([8; 16]);

#[test]
fn cow_relocation_uses_a_separate_authenticated_owner_and_resumes_after_disconnect() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let path = fixture.path();
    fs::copy(std::env::current_exe()?, path.join("owner-test"))?;

    let certs = TestCerts::new("gamja-block-import-test")?;
    let srv = certs.issue(PeerRole::Agent, "agent-srv")?;
    let adm = certs.issue(PeerRole::CsiController, "csi-ctrl-1")?;
    let wr = certs.issue(PeerRole::CsiNode, "csi-node-1")?;
    fs::write(path.join("ca.crt"), &certs.ca_pem)?;
    for (name, b) in [("server", &srv), ("admin", &adm), ("writer", &wr)] {
        fs::write(path.join(format!("{name}.crt")), &b.cert_pem)?;
        fs::write(path.join(format!("{name}.key")), &b.key_pem)?;
    }

    let writer = peer_writer_identity(&wr.cert_pem)?;
    let access = Access {
        volume: VOLUME,
        shard: SHARD,
        owner_epoch: OwnerEpoch(11),
        attachment: Attachment {
            generation: 2,
            writer,
        },
    };
    let next = Access {
        owner_epoch: OwnerEpoch(12),
        attachment: Attachment {
            generation: 3,
            writer,
        },
        ..access
    };

    let source_pool = Pool::create_image(path.join("source"), 64 << 20, volume::Limits::default())?;
    let target_id =
        Pool::create_image(path.join("target"), 64 << 20, volume::Limits::default())?.id();
    let source = source_pool.offline_block_owner(
        SHARD,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    source.create_volume(VOLUME, access.owner_epoch, 32 * SECTOR_BYTES as u64)?;
    source.attach(VOLUME, access.owner_epoch, access.attachment)?;
    source.write_and_flush(access, 0, &[7; 2 * SECTOR_BYTES])?;

    let mut target = Target::start(path)?;
    let mk_admin = |a| {
        BlockAdminClient::with_tls(
            ClientConfig::new(a, TOKEN),
            SHARD,
            target_id,
            &certs.ca_pem,
            &adm.cert_pem,
            &adm.key_pem,
        )
    };
    let admin = mk_admin(target.address)?;
    let import = RelocationImport {
        volume: VOLUME,
        epoch: next.owner_epoch,
        source_pool: source_pool.id(),
        bytes: 32 * SECTOR_BYTES as u64,
        attachment: access.attachment,
    };
    let unauth = BlockAdminClient::with_tls(
        ClientConfig::new(target.address, TOKEN),
        SHARD,
        target_id,
        &certs.ca_pem,
        &wr.cert_pem,
        &wr.key_pem,
    )?;
    assert!(matches!(
        unauth.begin_import(import, false),
        Err(Error::Unauthorized)
    ));

    let ticket = admin.begin_import(import, false)?;
    let batch = [RelocationChange {
        index: 0,
        data: Some(&[7; SECTOR_BYTES]),
    }];
    let altered = [RelocationChange {
        index: 0,
        data: Some(&[9; SECTOR_BYTES]),
    }];
    assert!(matches!(
        admin.import_batch(import, ticket.revision, 2, &batch),
        Err(Error::Conflict(_))
    ));
    admin.import_batch(import, ticket.revision, 1, &batch)?;
    admin.import_batch(import, ticket.revision, 1, &batch)?;
    assert!(matches!(
        admin.import_batch(import, ticket.revision, 1, &altered),
        Err(Error::Conflict(_))
    ));
    assert!(
        admin
            .grant(VOLUME, next.owner_epoch, next.attachment)
            .is_err()
    );

    let initial = source.prepare_cow_relocation(&admin, access)?;
    assert!(
        admin
            .import_batch(import, ticket.revision, 2, &altered)
            .is_err()
    );
    source.write_and_flush(access, 0, &[11; SECTOR_BYTES])?;
    target.stop()?;
    assert!(initial.catch_up().is_err());
    source.discard(access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
    source.flush(access)?;

    let target = Target::start(path)?;
    let admin = mk_admin(target.address)?;
    let ready = source.prepare_cow_relocation(&admin, access)?;
    source.write_and_flush(access, 2 * SECTOR_BYTES as u64, &[13; SECTOR_BYTES])?;
    let ready = ready.catch_up()?;
    source.write_and_flush(access, 0, &[17; SECTOR_BYTES])?;
    source.flush(access)?;
    assert_eq!(ready.finish()?, next.owner_epoch);
    assert!(source.write(access, 0, &[99; SECTOR_BYTES]).is_err());
    admin.verify_relocation(
        VOLUME,
        next.owner_epoch,
        Relocation {
            source_pool: source_pool.id(),
            bytes: import.bytes,
            writer_generation: access.attachment.generation,
        },
    )?;
    assert!(
        admin
            .grant(VOLUME, next.owner_epoch, access.attachment)
            .is_err()
    );
    admin.grant(VOLUME, next.owner_epoch, next.attachment)?;

    let client = BlockClient::with_tls(
        ClientConfig::new(target.address, TOKEN),
        &certs.ca_pem,
        &wr.cert_pem,
        &wr.key_pem,
    )?;
    let mut actual = [0; 3 * SECTOR_BYTES];
    client.read(next, 0, &mut actual)?;
    assert_eq!(&actual[..SECTOR_BYTES], &[17; SECTOR_BYTES]);
    assert_eq!(&actual[SECTOR_BYTES..2 * SECTOR_BYTES], &[0; SECTOR_BYTES]);
    assert_eq!(&actual[2 * SECTOR_BYTES..], &[13; SECTOR_BYTES]);
    client.flush(next)
}

struct Target {
    child: Child,
    address: SocketAddr,
}
impl Target {
    fn start(path: &Path) -> Result<Self> {
        let ready = path.join("ready");
        let _ = fs::remove_file(&ready);
        let child = Command::new(path.join("owner-test"))
            .args(["--ignored", "--exact", "block_import::block_import_target"])
            .env("GAMJA_IMPORT_TARGET_FIXTURE", path)
            .stdout(Stdio::null())
            .spawn()?;
        let mut t = Self {
            child,
            address: ([127, 0, 0, 1], 0).into(),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(v) = fs::read_to_string(&ready)
                && let Ok(a) = v.parse()
            {
                t.address = a;
                return Ok(t);
            }
            if let Some(s) = t.child.try_wait()? {
                return Err(Error::Conflict(format!("target exited: {s}").into()));
            }
            if Instant::now() >= deadline {
                return Err(Error::Conflict("target timeout".into()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn stop(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill()?;
            self.child.wait()?;
        }
        Ok(())
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[test]
#[ignore = "entry point for the separate Block import owner"]
fn block_import_target() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_IMPORT_TARGET_FIXTURE") else {
        return Ok(());
    };
    let path = Path::new(&path);
    let pool = Pool::open(&[path.join("target")], volume::Limits::default())?;
    let owner = Arc::new(pool.offline_block_owner(
        SHARD,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let mut cfg = ServerConfig::mtls(mtls_addr());
    cfg.block_admin = Some(BlockAdminPeer {
        input_reserved: false,
        identity: peer_writer_identity(&fs::read(path.join("admin.crt"))?)?,
        owner: owner.clone(),
    });
    let srv = start_block_tls(
        cfg,
        owner,
        &fs::read(path.join("server.crt"))?,
        &fs::read(path.join("server.key"))?,
        &fs::read(path.join("ca.crt"))?,
    )?;
    fs::write(path.join("ready"), srv.address().to_string())?;
    loop {
        std::thread::park();
    }
}
