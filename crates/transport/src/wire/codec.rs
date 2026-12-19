use super::{
    MAX_MESSAGE, MAX_STRING, REQUEST_MAGIC, RESPONSE_MAGIC, RESPONSE_PREFIX_BYTES, VERSION,
};
#[cfg(feature = "object")]
use model::{ChunkId, DatasetId, ObjectCondition, ObjectVersion};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const MAX_JSON_PAYLOAD: usize = MAX_MESSAGE - 32;

pub(crate) struct Encoder {
    bytes: Vec<u8>,
}
impl Encoder {
    pub(crate) const EMPTY_SUCCESS: [u8; RESPONSE_PREFIX_BYTES] = {
        let mut bytes = [0; RESPONSE_PREFIX_BYTES];
        let (magic, tail) = bytes.split_at_mut(RESPONSE_MAGIC.len());
        magic.copy_from_slice(RESPONSE_MAGIC);
        let (version, _) = tail.split_at_mut(size_of::<u16>());
        version.copy_from_slice(&VERSION.to_le_bytes());
        bytes
    };

    pub fn request(command: u8) -> Self {
        let mut s = Self {
            bytes: Vec::with_capacity(128),
        };
        s.bytes.extend_from_slice(REQUEST_MAGIC);
        s.u16(VERSION);
        s.u8(command);
        s
    }
    pub fn response() -> Self {
        let mut s = Self {
            bytes: Vec::with_capacity(128),
        };
        s.bytes.extend_from_slice(&Self::EMPTY_SUCCESS);
        s
    }
    pub fn error() -> Self {
        let mut s = Self::response();
        s.bytes[10] = 1;
        s
    }
    pub fn raw() -> Self {
        Self {
            bytes: Vec::with_capacity(128),
        }
    }
    pub fn u8(&mut self, n: u8) {
        self.bytes.push(n)
    }
    pub fn u16(&mut self, n: u16) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    pub fn u32(&mut self, n: u32) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    pub fn u64(&mut self, n: u64) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    #[cfg(feature = "object")]
    pub fn dataset(&mut self, id: DatasetId) {
        self.u64(id.0)
    }
    #[cfg(any(feature = "object", feature = "block"))]
    pub fn fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.bytes.extend_from_slice(bytes);
    }
    pub fn raw_slice(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }
    pub fn string(&mut self, s: &str) -> Result<()> {
        if s.len() > MAX_STRING {
            return Err(Error::InvalidArgument("RPC string exceeds limit".into()));
        }
        self.u32(model::binary::checked_u32_len(s.len(), "RPC string")?);
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
    #[cfg(feature = "object")]
    pub fn metadata(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > super::MAX_METADATA {
            return Err(Error::InvalidArgument(
                "RPC object metadata exceeds 16 KiB".into(),
            ));
        }
        self.u32(model::binary::checked_u32_len(
            bytes.len(),
            "RPC object metadata",
        )?);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    #[cfg(feature = "object")]
    pub fn optional_string(&mut self, s: Option<&str>) -> Result<()> {
        self.u8(u8::from(s.is_some()));
        if let Some(s) = s {
            self.string(s)?
        }
        Ok(())
    }

    #[cfg(feature = "object")]
    pub fn publication_request(&mut self, request: &model::PublicationRequest) -> Result<()> {
        request.validate()?;
        self.dataset(request.dataset_id);
        self.string(&request.key)?;
        self.bytes.extend(request.request_id.0);
        self.bytes.extend(request.signature.0);
        self.condition(request.condition);
        self.metadata(&request.application_metadata)
    }
    #[cfg(feature = "object")]
    pub fn publication_result(&mut self, object: &model::ObjectInfo) -> Result<()> {
        let bytes = model::encode_publication_result(object)?;
        self.u32(model::binary::checked_u32_len(
            bytes.len(),
            "RPC publication result",
        )?);
        self.bytes.extend(bytes);
        Ok(())
    }
    #[cfg(feature = "object")]
    pub fn condition(&mut self, condition: ObjectCondition) {
        match condition {
            ObjectCondition::Any => self.u8(0),
            ObjectCondition::Missing => self.u8(1),
            ObjectCondition::Version(version) => {
                self.u8(2);
                self.bytes.extend_from_slice(&version.0)
            }
        }
    }
    pub fn json_request<T: Serialize>(command: u8, payload: &T) -> Result<Self> {
        let json = serde_json::to_vec(payload)
            .map_err(|_| Error::InvalidArgument("failed to encode RPC JSON request".into()))?;
        if json.len() > MAX_JSON_PAYLOAD {
            return Err(Error::InvalidArgument(
                "RPC JSON request exceeds limit".into(),
            ));
        }
        let mut enc = Self::request(command);
        enc.u32(model::binary::checked_u32_len(
            json.len(),
            "RPC JSON request",
        )?);
        enc.raw_slice(&json);
        Ok(enc)
    }
    pub fn json_response<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(payload).map_err(Error::backend)?;
        if json.len() > MAX_JSON_PAYLOAD {
            return Err(Error::ResourceExhausted(
                "RPC JSON response exceeds limit".into(),
            ));
        }
        let mut enc = Self::response();
        enc.u32(model::binary::checked_u32_len(
            json.len(),
            "RPC JSON response",
        )?);
        enc.raw_slice(&json);
        enc.finish()
    }
    pub(crate) fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }
    pub fn finish(self) -> Result<Vec<u8>> {
        if self.bytes.len() > MAX_MESSAGE {
            Err(Error::ResourceExhausted("RPC message exceeds limit".into()))
        } else {
            Ok(self.bytes)
        }
    }
}

pub(crate) struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Decoder<'a> {
    pub fn request(bytes: &'a [u8]) -> Result<(u8, Self)> {
        let mut d = Self::raw(bytes)?;
        if d.take(8)? != REQUEST_MAGIC || d.u16()? != VERSION {
            return Err(Error::InvalidArgument(
                "unsupported RPC request version".into(),
            ));
        }
        let command = d.u8()?;
        Ok((command, d))
    }
    pub fn response(bytes: &'a [u8]) -> Result<Self> {
        let mut d = Self::raw(bytes)?;
        if d.take(8)? != RESPONSE_MAGIC || d.u16()? != VERSION {
            return Err(Error::Corruption("unsupported RPC response version".into()));
        }
        match d.u8()? {
            0 => Ok(d),
            1 => {
                let error = d.remote_error()?;
                d.finish()?;
                Err(error)
            }
            _ => Err(Error::Corruption("invalid RPC response status".into())),
        }
    }
    pub fn raw(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::InvalidArgument("RPC message exceeds limit".into()));
        }
        Ok(Self { bytes, position: 0 })
    }
    pub(crate) fn take_remaining(&mut self) -> &'a [u8] {
        let rest = &self.bytes[self.position..];
        self.position = self.bytes.len();
        rest
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(n)
            .ok_or(Error::InvalidArgument("RPC field overflow".into()))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or(Error::InvalidArgument("truncated RPC field".into()))?;
        self.position = end;
        Ok(bytes)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        model::binary::read_u16_le(self.take(2)?)
    }
    pub fn u32(&mut self) -> Result<u32> {
        model::binary::read_u32_le(self.take(4)?)
    }
    pub fn u64(&mut self) -> Result<u64> {
        model::binary::read_u64_le(self.take(8)?)
    }
    #[cfg(feature = "object")]
    pub fn dataset(&mut self) -> Result<DatasetId> {
        Ok(DatasetId(self.u64()?))
    }
    pub fn string(&mut self) -> Result<String> {
        let length = self.u32()? as usize;
        if length > MAX_STRING {
            return Err(Error::InvalidArgument("RPC string exceeds limit".into()));
        }
        let slice = self.take(length)?;
        let s = std::str::from_utf8(slice)
            .map_err(|_| Error::InvalidArgument("RPC string is not UTF-8".into()))?;
        Ok(s.to_owned())
    }
    #[cfg(feature = "object")]
    pub fn metadata(&mut self) -> Result<Vec<u8>> {
        let length = self.u32()? as usize;
        if length > super::MAX_METADATA {
            return Err(Error::InvalidArgument(
                "RPC object metadata exceeds 16 KiB".into(),
            ));
        }
        Ok(self.take(length)?.to_vec())
    }
    #[cfg(feature = "object")]
    pub fn optional_string(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(Error::InvalidArgument("invalid optional string tag".into())),
        }
    }

    #[cfg(feature = "object")]
    pub fn publication_request(&mut self) -> Result<model::PublicationRequest> {
        let request = model::PublicationRequest {
            dataset_id: self.dataset()?,
            key: self.string()?,
            request_id: ChunkId(model::binary::read_bytes(self.take(32)?)?),
            signature: ChunkId(model::binary::read_bytes(self.take(32)?)?),
            condition: self.condition()?,
            application_metadata: self.metadata()?,
        };
        request.validate()?;
        Ok(request)
    }
    #[cfg(feature = "object")]
    pub fn publication_result(&mut self) -> Result<model::ObjectInfo> {
        let length = self.u32()? as usize;
        if length > model::MAX_RESULT_BYTES {
            return Err(Error::Corruption(
                "remote publication result exceeds limit".into(),
            ));
        }
        model::decode_publication_result(self.take(length)?)
    }
    #[cfg(feature = "object")]
    pub fn condition(&mut self) -> Result<ObjectCondition> {
        match self.u8()? {
            0 => Ok(ObjectCondition::Any),
            1 => Ok(ObjectCondition::Missing),
            2 => Ok(ObjectCondition::Version(ObjectVersion(
                model::binary::read_bytes(self.take(32)?)?,
            ))),
            _ => Err(Error::InvalidArgument(
                "invalid RPC object condition".into(),
            )),
        }
    }
    pub fn json_request<T: DeserializeOwned>(&mut self) -> Result<T> {
        let len = self.u32()? as usize;
        if len > MAX_JSON_PAYLOAD {
            return Err(Error::InvalidArgument(
                "RPC JSON request exceeds limit".into(),
            ));
        }
        serde_json::from_slice(self.take(len)?)
            .map_err(|_| Error::InvalidArgument("malformed RPC JSON request".into()))
    }
    pub fn json_response<T: DeserializeOwned>(&mut self) -> Result<T> {
        let len = self.u32()? as usize;
        if len > MAX_JSON_PAYLOAD {
            return Err(Error::Corruption("RPC JSON response exceeds limit".into()));
        }
        serde_json::from_slice(self.take(len)?)
            .map_err(|_| Error::Corruption("malformed RPC JSON response".into()))
    }
    pub fn finish(self) -> Result<()> {
        self.finish_ref()
    }
    pub fn finish_ref(&self) -> Result<()> {
        if self.position != self.bytes.len() {
            Err(Error::InvalidArgument("trailing RPC bytes".into()))
        } else {
            Ok(())
        }
    }
}
