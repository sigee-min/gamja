use crate::wire::*;
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime};

pub const SUPPORTED: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 3)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 9)
    | (1 << 10)
    | (1 << 11)
    | (1 << 15)
    | (1 << 16)
    | (1 << 17)
    | (1 << 18)
    | (1 << 19)
    | (1 << 20)
    | (1 << 26)
    | (1 << 27)
    | (1 << 28)
    | (1 << 29)
    | (1 << 30)
    | (1 << 31)
    | (1 << 33)
    | (1 << 34)
    | (1 << 35)
    | (1 << 36)
    | (1 << 37)
    | (1 << 45)
    | (1 << 47)
    | (1 << 48)
    | (1 << 51)
    | (1 << 52)
    | (1 << 53)
    | (1 << 54)
    | (1 << 55);
pub const WRITABLE: u64 = (1 << 4) | (1 << 33) | (1 << 36) | (1 << 37) | (1 << 48) | (1 << 54);

fn time(out: &mut Encoder, t: FileTime) {
    out.u64(t.seconds as u64);
    out.u32(t.nanos);
}
fn read_time(input: &mut Decoder<'_>) -> Result<FileTime> {
    let seconds = input.u64()? as i64;
    let nanos = input.u32()?;
    if nanos >= 1_000_000_000 {
        return Err(NfsError(INVAL));
    }
    Ok(FileTime { seconds, nanos })
}

pub fn decode(input: &mut Decoder<'_>) -> Result<(u64, FileSetAttributes)> {
    let bits = input.bitmap()?;
    let bytes = input.opaque(8192)?;
    if bits & !WRITABLE != 0 {
        return Err(NfsError(ATTRNOTSUPP));
    }
    let mut d = Decoder::new(bytes);
    let mut attr = FileSetAttributes::default();
    for bit in 0..64 {
        if bits & (1u64 << bit) == 0 {
            continue;
        }
        match bit {
            4 => attr.size = Some(d.u64()?),
            33 => {
                let mode = d.u32()?;
                if mode & !0o7777 != 0 {
                    return Err(NfsError(INVAL));
                }
                attr.mode = Some(mode);
            }
            36 => attr.uid = Some(owner(&d.string(1024)?)?),
            37 => attr.gid = Some(owner(&d.string(1024)?)?),
            48 => match d.u32()? {
                0 => attr.atime_now = true,
                1 => attr.atime = Some(read_time(&mut d)?),
                _ => return Err(NfsError(BADXDR)),
            },
            54 => match d.u32()? {
                0 => attr.mtime_now = true,
                1 => attr.mtime = Some(read_time(&mut d)?),
                _ => return Err(NfsError(BADXDR)),
            },
            _ => return Err(NfsError(ATTRNOTSUPP)),
        }
    }
    d.finish()?;
    Ok((bits, attr))
}
fn owner(value: &str) -> Result<u32> {
    value
        .split('@')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| NfsError(BADOWNER))
}

pub fn encode(
    requested: u64,
    attrs: &FileAttributes,
    handle: &[u8],
    export: [u8; 16],
    lease: u32,
    max_io: u32,
) -> Result<Encoder> {
    if requested & ((1 << 48) | (1 << 54)) != 0 {
        return Err(NfsError(INVAL));
    }
    let bits = requested & SUPPORTED;
    let (mut out, mut rem) = (Encoder::default(), bits);
    out.bytes
        .reserve(24 + handle.len() + bits.count_ones() as usize * 8);
    out.bitmap(bits);
    out.u32(0);
    let start = out.bytes.len();
    while rem != 0 {
        let bit = rem.trailing_zeros();
        rem &= rem - 1;
        match bit {
            0 => out.bitmap(SUPPORTED),
            1 => out.u32(match attrs.kind {
                FileKind::File => 1,
                FileKind::Directory => 2,
                FileKind::Symlink => 5,
            }),
            2 => out.u32(0),
            3 => out.u64(attrs.change),
            4 => out.u64(attrs.size),
            5 | 6 | 9 | 15 | 17 | 18 | 26 | 34 => out.bool(true),
            7 | 16 => out.bool(false),
            8 => out.fixed(&export),
            10 => out.u32(lease),
            11 => out.u32(OK),
            19 => out.opaque(handle),
            20 | 55 => out.u64(attrs.inode),
            27 => out.u64(i64::MAX as u64),
            28 => out.u32(u32::MAX),
            29 => out.u32(255),
            30 | 31 => out.u64(max_io as u64),
            33 => out.u32(attrs.mode & 0o7777),
            35 => out.u32(attrs.nlink),
            36 => out.string(&attrs.uid.to_string()),
            37 => out.string(&attrs.gid.to_string()),
            45 => out.u64(attrs.size),
            47 => time(&mut out, attrs.atime),
            51 => time(
                &mut out,
                FileTime {
                    seconds: 0,
                    nanos: 1,
                },
            ),
            52 => time(&mut out, attrs.ctime),
            53 => time(&mut out, attrs.mtime),
            _ => return Err(NfsError(ATTRNOTSUPP)),
        }
    }
    // The length goes into its place in front of the values, as an XDR opaque would write it.
    let len = out.bytes.len() - start;
    let wire_len = u32::try_from(len).map_err(|_| NfsError(SERVERFAULT))?;
    out.bytes[start - 4..start].copy_from_slice(&wire_len.to_be_bytes());
    out.bytes.resize(out.bytes.len() + (4 - len % 4) % 4, 0);
    Ok(out)
}
