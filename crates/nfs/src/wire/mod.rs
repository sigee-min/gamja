//! Bounded XDR and NFSv4.0 constants (RFC 7530).
pub mod attributes;
mod status;
use std::fmt;

pub const OK: u32 = 0;
pub const PERM: u32 = 1;
pub const NOENT: u32 = 2;
pub const IO: u32 = 5;
pub const ACCESS: u32 = 13;
pub const EXIST: u32 = 17;
pub const XDEV: u32 = 18;
pub const NOTDIR: u32 = 20;
pub const ISDIR: u32 = 21;
pub const INVAL: u32 = 22;
pub const FBIG: u32 = 27;
pub const NOSPC: u32 = 28;
pub const ROFS: u32 = 30;
pub const NAMETOOLONG: u32 = 63;
pub const NOTEMPTY: u32 = 66;
pub const STALE: u32 = 70;
pub const BADHANDLE: u32 = 10001;
pub const NOTSUPP: u32 = 10004;
pub const SERVERFAULT: u32 = 10006;
pub const DELAY: u32 = 10008;
pub const DENIED: u32 = 10010;
pub const EXPIRED: u32 = 10011;
pub const LOCKED: u32 = 10012;
pub const GRACE: u32 = 10013;
pub const SHARE_DENIED: u32 = 10015;
pub const WRONGSEC: u32 = 10016;
pub const RESOURCE: u32 = 10018;
pub const NOFILEHANDLE: u32 = 10020;
pub const MINOR_VERS_MISMATCH: u32 = 10021;
pub const STALE_CLIENTID: u32 = 10022;
pub const STALE_STATEID: u32 = 10023;
pub const OLD_STATEID: u32 = 10024;
pub const BAD_STATEID: u32 = 10025;
pub const BAD_SEQID: u32 = 10026;
pub const ATTRNOTSUPP: u32 = 10032;
pub const NO_GRACE: u32 = 10033;
pub const RECLAIM_BAD: u32 = 10034;
pub const BADXDR: u32 = 10036;
pub const LOCKS_HELD: u32 = 10037;
pub const OPENMODE: u32 = 10038;
pub const BADOWNER: u32 = 10039;
pub const BADCHAR: u32 = 10040;
pub const BADNAME: u32 = 10041;
pub const OP_ILLEGAL: u32 = 10044;
pub const TOOSMALL: u32 = 10005;
pub const BAD_COOKIE: u32 = 10003;
pub const SAME: u32 = 10009;
pub const NOT_SAME: u32 = 10027;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NfsError(pub u32);
impl fmt::Display for NfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NFSv4 status {}", self.0)
    }
}
impl std::error::Error for NfsError {}
impl From<std::io::Error> for NfsError {
    fn from(error: std::io::Error) -> Self {
        Self(match error.kind() {
            std::io::ErrorKind::NotFound => NOENT,
            std::io::ErrorKind::PermissionDenied => ACCESS,
            std::io::ErrorKind::AlreadyExists => EXIST,
            std::io::ErrorKind::InvalidInput => INVAL,
            _ => Self::io_status("local I/O", &error),
        })
    }
}
pub type Result<T> = std::result::Result<T, NfsError>;

pub struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub fn position(&self) -> usize {
        self.position
    }
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }
    pub fn slice(&self, start: usize, end: usize) -> &'a [u8] {
        &self.bytes[start..end]
    }
    pub fn fixed(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(n).ok_or(NfsError(BADXDR))?;
        let bytes = self.bytes.get(self.position..end).ok_or(NfsError(BADXDR))?;
        self.position = end;
        Ok(bytes)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.fixed(N)?.try_into().map_err(|_| NfsError(BADXDR))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn bool(&mut self) -> Result<bool> {
        match self.u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(NfsError(BADXDR)),
        }
    }
    pub fn opaque(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(NfsError(BADXDR));
        }
        let bytes = self.fixed(n)?;
        if self.fixed((4 - n % 4) % 4)?.iter().any(|byte| *byte != 0) {
            return Err(NfsError(BADXDR));
        }
        Ok(bytes)
    }
    pub fn string(&mut self, max: usize) -> Result<String> {
        std::str::from_utf8(self.opaque(max)?)
            .map(str::to_owned)
            .map_err(|_| NfsError(BADCHAR))
    }
    pub fn bitmap(&mut self) -> Result<u64> {
        let count = self.u32()?;
        if count > 3 {
            return Err(NfsError(BADXDR));
        }
        let mut bits = 0;
        for n in 0..count {
            let word = self.u32()?;
            if n < 2 {
                bits |= (word as u64) << (n * 32);
            } else if word != 0 {
                return Err(NfsError(ATTRNOTSUPP));
            }
        }
        Ok(bits)
    }
    pub fn finish(&self) -> Result<()> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(NfsError(BADXDR))
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct Encoder {
    pub bytes: Vec<u8>,
}
impl Encoder {
    pub fn u32(&mut self, n: u32) {
        self.bytes.extend(n.to_be_bytes());
    }
    pub fn u64(&mut self, n: u64) {
        self.bytes.extend(n.to_be_bytes());
    }
    pub fn bool(&mut self, n: bool) {
        self.u32(u32::from(n));
    }
    pub fn fixed(&mut self, b: &[u8]) {
        self.bytes.extend_from_slice(b);
    }
    pub fn opaque(&mut self, b: &[u8]) {
        let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
        let slice = &b[..len as usize];
        self.u32(len);
        self.fixed(slice);
        self.bytes
            .resize(self.bytes.len() + (4 - slice.len() % 4) % 4, 0);
    }
    pub fn string(&mut self, s: &str) {
        self.opaque(s.as_bytes());
    }
    pub fn bitmap(&mut self, b: u64) {
        let n = if b >> 32 != 0 {
            2
        } else if b != 0 {
            1
        } else {
            0
        };
        self.u32(n);
        if n >= 1 {
            self.u32(b as u32);
        }
        if n >= 2 {
            self.u32((b >> 32) as u32);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateId {
    pub sequence: u32,
    pub other: [u8; 12],
}
impl StateId {
    pub fn decode(input: &mut Decoder<'_>) -> Result<Self> {
        Ok(Self {
            sequence: input.u32()?,
            other: input.array()?,
        })
    }
    pub fn encode(self, out: &mut Encoder) {
        out.u32(self.sequence);
        out.fixed(&self.other);
    }
    pub fn anonymous(self) -> bool {
        self.sequence == 0 && self.other == [0; 12]
    }
}

pub fn component(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        Err(NfsError(BADNAME))
    } else if name.len() > 255 {
        Err(NfsError(NAMETOOLONG))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_string_prevalidates_utf8_and_preserves_wire_errors() {
        let mut encoded = Encoder::default();
        encoded.string("gamja-파일");
        let mut decoder = Decoder::new(&encoded.bytes);
        assert_eq!(decoder.string(64).unwrap(), "gamja-파일");
        decoder.finish().unwrap();

        let mut invalid_utf8 = Encoder::default();
        invalid_utf8.opaque(&[0xff, 0xfe, 0x80]);
        let mut decoder = Decoder::new(&invalid_utf8.bytes);
        assert_eq!(decoder.string(64), Err(NfsError(BADCHAR)));

        let mut non_zero_pad = Encoder::default();
        non_zero_pad.opaque(b"a");
        *non_zero_pad.bytes.last_mut().unwrap() = 1;
        let mut decoder = Decoder::new(&non_zero_pad.bytes);
        assert_eq!(decoder.string(64), Err(NfsError(BADXDR)));

        let mut decoder = Decoder::new(&encoded.bytes);
        assert_eq!(decoder.string(3), Err(NfsError(BADXDR)));
    }
}
