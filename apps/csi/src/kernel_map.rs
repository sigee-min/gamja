//! Fixed-layout handoff of a controller grant to the Linux block data path.
use crate::config;
use crate::protocol::PublishGrant;
use contracts::block::{Attachment, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeId};
use model::{Error, Result};
use std::net::SocketAddr;

const MAGIC: &[u8; 8] = &model::binary::Magic::CsiBlockMap.as_8();
const VERSION: u16 = 1;
const HEADER_BYTES: usize = 88;
const ROUTE_BYTES: usize = 56;

/// Serialize the published stripe order. The attachment and map epochs come from the grant.
/// The transport authenticates connections to these endpoints separately.
pub(crate) fn encode(
    grant: &PublishGrant,
    volume: VolumeId,
    writer: [u8; 16],
    max_io_bytes: u32,
) -> Result<Vec<u8>> {
    let attachment = Attachment {
        generation: grant.generation,
        writer,
    };
    attachment.validate()?;
    let (layout, map_epoch) = grant.placement(volume)?;
    if max_io_bytes == 0
        || max_io_bytes as usize > MAX_BLOCK_IO_BYTES
        || !(max_io_bytes as usize).is_multiple_of(SECTOR_BYTES)
    {
        return Err(Error::InvalidArgument(
            "invalid kernel Block transfer limit".into(),
        ));
    }

    let route_count = model::binary::checked_u16_len(grant.routes.len(), "kernel map routes")?;
    let mut bytes = Vec::with_capacity(HEADER_BYTES + ROUTE_BYTES * grant.routes.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&[0; 2]);
    bytes.extend_from_slice(&route_count.to_le_bytes());
    bytes.extend_from_slice(&[0; 2]);
    bytes.extend_from_slice(&map_epoch.to_le_bytes());
    bytes.extend_from_slice(&attachment.generation.to_le_bytes());
    bytes.extend_from_slice(&layout.size().to_le_bytes());
    bytes.extend_from_slice(&layout.stripe_bytes().to_le_bytes());
    bytes.extend_from_slice(&volume.0);
    bytes.extend_from_slice(&attachment.writer);
    bytes.extend_from_slice(&max_io_bytes.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);

    for route in &grant.routes {
        let (family, address, scope, flow) = match route.address {
            SocketAddr::V4(endpoint) => {
                let mut address = [0; 16];
                address[..4].copy_from_slice(&endpoint.ip().octets());
                (4, address, 0, 0)
            }
            SocketAddr::V6(endpoint) => (
                6,
                endpoint.ip().octets(),
                endpoint.scope_id(),
                endpoint.flowinfo(),
            ),
        };
        bytes.extend_from_slice(&route.shard.to_le_bytes());
        bytes.extend_from_slice(&route.address.port().to_le_bytes());
        bytes.extend_from_slice(&[family, 0]);
        bytes.extend_from_slice(&route.epoch.to_le_bytes());
        bytes.extend_from_slice(&address);
        bytes.extend_from_slice(&config::identity(&route.pool)?);
        bytes.extend_from_slice(&scope.to_le_bytes());
        bytes.extend_from_slice(&flow.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::config::Route;
    use std::{
        fs,
        io::Write,
        net::SocketAddrV6,
        path::Path,
        process::{Command, Stdio},
    };

    #[test]
    fn kernel_decoder_matches_published_placement_and_relocated_lane() {
        let dir = tempfile::tempdir().unwrap();
        let (check, path, orig) = (
            dir.path().join("map-check"),
            dir.path().join("map"),
            dir.path().join("original"),
        );
        let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let drv = ws.join("apps/csi/drivers/block");
        assert!(
            Command::new("cc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&check)
                .arg(drv.join("map.c"))
                .arg("-I")
                .arg(&drv)
                .arg(ws.join("apps/csi/drivers/block/tests/map_check.c"))
                .status()
                .unwrap()
                .success()
        );

        let (vol, writer, max_t, stripe) = (
            VolumeId([0x21; 16]),
            [0x39; 16],
            3 * SECTOR_BYTES as u32,
            config::STRIPE_BYTES,
        );
        for routes in [2, 4, 8, 64] {
            let mut grant = PublishGrant {
                bytes: stripe * (routes + 2) + SECTOR_BYTES as u64,
                generation: 5,
                routes: (0..routes)
                    .map(|l| Route {
                        shard: (100 - l) as u32,
                        epoch: l + 1,
                        pool: format!("{:032x}", l + 1),
                        address: ([127, 0, 0, 1], 4000 + l as u16).into(),
                    })
                    .collect(),
            };
            fs::write(&orig, encode(&grant, vol, writer, max_t).unwrap()).unwrap();
            for moved in [false, true] {
                if moved {
                    grant.routes[1].epoch += 1;
                    grant.routes[1].pool = format!("{:032x}", 500);
                    grant.routes[1].address =
                        SocketAddrV6::new("fe80::12".parse().unwrap(), 9123, 3, 7).into();
                }
                let (layout, epoch) = grant.placement(vol).unwrap();
                fs::write(&path, encode(&grant, vol, writer, max_t).unwrap()).unwrap();
                let mut proc = Command::new(&check)
                    .arg(&path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut inp = proc.stdin.take().unwrap();
                let io = [
                    (0, layout.size() as usize),
                    (stripe - SECTOR_BYTES as u64, 2 * SECTOR_BYTES),
                    (layout.size() - SECTOR_BYTES as u64, SECTOR_BYTES),
                ];
                for (o, l) in io {
                    writeln!(inp, "{o} {l}").unwrap();
                }
                writeln!(inp, "{} {SECTOR_BYTES}\n1 {SECTOR_BYTES}", layout.size()).unwrap();
                drop(inp);
                let out = proc.wait_with_output().unwrap();
                assert!(out.status.success());
                let parsed = String::from_utf8(out.stdout).unwrap();
                let mut lines = parsed.lines();
                assert_eq!(lines.next().unwrap(), format!("{epoch} 5 {routes}"));
                for r in &grant.routes {
                    let addr = match r.address {
                        SocketAddr::V4(ep) => {
                            let [a, b, c, d] = ep.ip().octets();
                            format!("4 0 0 {a} {b} {c} {d}{}", " 0".repeat(12))
                        }
                        SocketAddr::V6(ep) => format!(
                            "6 {} {} {}",
                            ep.scope_id(),
                            ep.flowinfo(),
                            ep.ip().octets().map(|b| b.to_string()).join(" ")
                        ),
                    };
                    assert_eq!(
                        lines.next().unwrap(),
                        format!("{} {} {} {addr}", r.shard, r.epoch, r.address.port())
                    );
                }
                for (o, l) in io {
                    for sp in layout.segments_with_limit(o, l, max_t as usize).unwrap() {
                        assert_eq!(
                            lines.next().unwrap(),
                            format!("{} {} {}", sp.shard.0, sp.offset, sp.len)
                        );
                    }
                }
                assert_eq!(
                    (lines.next(), lines.next(), lines.next()),
                    (Some("invalid"), Some("invalid"), None)
                );
            }
            assert!(
                Command::new(&check)
                    .args([&orig, &path])
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(
                Command::new(&check)
                    .args([&path, &orig])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );
            fs::write(&path, encode(&grant, vol, [0x40; 16], max_t).unwrap()).unwrap();
            assert_eq!(
                Command::new(&check)
                    .args([&orig, &path])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );
            grant.routes[0].address = ([127, 0, 0, 1], 5001).into();
            let mut dmg = encode(&grant, vol, writer, max_t).unwrap();
            fs::write(&path, &dmg).unwrap();
            assert_eq!(
                Command::new(&check)
                    .args([&orig, &path])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );
            dmg[HEADER_BYTES + 6] = 0;
            fs::write(&path, dmg).unwrap();
            assert_eq!(
                Command::new(&check).arg(&path).status().unwrap().code(),
                Some(2)
            );
        }
    }
}
