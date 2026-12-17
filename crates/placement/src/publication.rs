use model::{
    ChunkId, Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
};

const OWNER_WITNESS_VERSION: u16 = 1;
const OWNER_WITNESS_LABEL: &str = "owner publication witness";
const OWNER_WITNESS_BODY_LEN: usize = 16 + 16 + 8 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedOwner {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PublishedOwnerRecord {
    owner: PublishedOwner,
    route_hash: [u8; 32],
}

impl PublishedOwner {
    pub fn new(source: [u8; 16], epoch: u64, destination: [u8; 16]) -> Result<Self> {
        if source == [0; 16] || destination == [0; 16] || epoch == 0 {
            return Err(Error::InvalidArgument("invalid owner publication".into()));
        }
        Ok(Self {
            source,
            destination,
            epoch: epoch
                .checked_add(1)
                .ok_or(Error::InvalidArgument("owner epoch exhausted".into()))?,
        })
    }

    fn validate(self) -> Result<()> {
        if self.source == [0; 16] || self.destination == [0; 16] || self.epoch <= 1 {
            return Err(Error::InvalidArgument("invalid owner publication".into()));
        }
        Ok(())
    }

    pub fn encode(&self, route: &[u8]) -> Result<Vec<u8>> {
        let record = PublishedOwnerRecord {
            owner: *self,
            route_hash: ChunkId::from_bytes(route).0,
        };
        encode_sealed_frame(
            Magic::PlacementOwnerWitness.as_bytes(),
            OWNER_WITNESS_VERSION,
            Endian::Big,
            OWNER_WITNESS_BODY_LEN,
            &record,
        )
    }

    pub fn decode(route: &[u8], record: &[u8]) -> Result<Self> {
        let decoded: PublishedOwnerRecord = decode_sealed_frame(
            record,
            Magic::PlacementOwnerWitness.as_bytes(),
            OWNER_WITNESS_VERSION,
            Endian::Big,
            OWNER_WITNESS_LABEL,
        )?;
        if decoded.route_hash != ChunkId::from_bytes(route).0 {
            return Err(Error::Corruption(
                "owner publication differs from its durable route".into(),
            ));
        }
        Ok(decoded.owner)
    }
}

impl Encode for PublishedOwnerRecord {
    fn encode(&self, writer: &mut BinaryWriter) -> Result<()> {
        self.owner.validate()?;
        writer.write_bytes(&self.owner.source);
        writer.write_bytes(&self.owner.destination);
        writer.write_u64(self.owner.epoch, Endian::Big);
        writer.write_bytes(&self.route_hash);
        Ok(())
    }
}

impl Decode for PublishedOwnerRecord {
    fn decode(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let source = reader.read_bytes::<16>()?;
        let destination = reader.read_bytes::<16>()?;
        let epoch = reader.read_u64(Endian::Big)?;
        let route_hash = reader.read_bytes::<32>()?;
        let owner = PublishedOwner {
            source,
            destination,
            epoch,
        };
        if owner.validate().is_err() {
            return Err(Error::Corruption(
                "corrupt owner publication witness: invalid owner fields".into(),
            ));
        }
        Ok(Self { owner, route_hash })
    }
}

