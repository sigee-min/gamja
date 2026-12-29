use crate::blob::journal::MAX_FRAMES;
use contracts::s3_events::{ObjectCreatedKind, S3EventPublicationSource};
use contracts::slab::{Codec, ExtentPtr, PTR_DELTA_BYTES, PTR_INLINE_BYTES};
use contracts::storage::RequestBinding;
use model::{
    binary::{BinaryReader, BinaryWriter, Endian},
    *,
};
use volume::{Store, budget::MemoryLease, journal::Record};

pub(super) const MUTATION_BYTES: usize = 4 + 32 + 4 + 32;
const HAS_S3_SOURCE: u32 = 1 << 31;
const HAS_BINDING: u32 = 1 << 28;
const HAS_MANIFEST: u32 = 1 << 29;
const DESCRIPTOR_V2: u32 = 1 << 30;
const MAX_SOURCE_BYTES: usize = 1 + contracts::s3_events::codec::MAX_SOURCE_BYTES;
const MAX_DESCRIPTOR_BYTES: usize =
    4 + 64 + MAX_RESULT_BYTES + MAX_FRAMES * PTR_DELTA_BYTES + MAX_SOURCE_BYTES;
pub(super) const DESCRIPTOR_MEMORY: usize = 2 * MAX_DESCRIPTOR_BYTES + 1024;

pub(super) fn key_hash(dataset: DatasetId, key: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&dataset.0.to_be_bytes());
    hash.update(key.as_bytes());
    *hash.finalize().as_bytes()
}

pub(super) fn encode_descriptor(
    object: &ObjectInfo,
    ptrs: &[ExtentPtr],
    attempt: Option<OperationId>,
    binding: Option<RequestBinding>,
    source: Option<&S3EventPublicationSource>,
) -> Result<Vec<u8>> {
    let object = encode_publication_result(object)?;
    let mut object_len = model::binary::checked_u32_len(object.len(), "journal_object_descriptor")?;
    let mut bytes = BinaryWriter::with_capacity(
        4 + object.len() + ptrs.len() * PTR_DELTA_BYTES + source.map_or(0, |_| MAX_SOURCE_BYTES),
    );
    if source.is_some() {
        object_len |= HAS_S3_SOURCE;
    }
    if attempt.is_some() {
        object_len |= HAS_MANIFEST;
    }
    if binding.is_some() {
        object_len |= HAS_BINDING;
    }
    bytes.write_u32(object_len | DESCRIPTOR_V2, Endian::Big);
    bytes.as_mut_vec().extend(object);
    if let Some(source) = source {
        bytes.write_u8(source.kind.tag());
        source.write_identity(&mut bytes)?;
    }
    if let Some(binding) = binding {
        bytes.as_mut_vec().extend(binding.id.0);
        bytes.as_mut_vec().extend(binding.fingerprint.0);
    }
    if let Some(id) = attempt {
        bytes.as_mut_vec().extend(id.0.to_be_bytes());
    }
    for ptr in ptrs {
        ptr.encode_into(bytes.as_mut_vec())?;
    }
    Ok(bytes.into_bytes())
}

pub(super) struct Descriptor {
    pub object: ObjectInfo,
    pub source: Option<S3EventPublicationSource>,
    pub root: Root,
    pub memory: MemoryLease,
}

pub(super) struct Root {
    pub binding: Option<RequestBinding>,
    pub ptrs: Vec<ExtentPtr>,
    pub attempt: Option<OperationId>,
}

pub(super) struct Entry {
    key_hash: [u8; 32],
    description_bytes: usize,
    description_hash: [u8; 32],
}

fn decode_ptrs(mut bytes: &[u8]) -> Result<Vec<ExtentPtr>> {
    let mut ptrs = Vec::with_capacity(bytes.len() / PTR_INLINE_BYTES);
    while !bytes.is_empty() {
        let Some(&codec_raw) = bytes.get(4) else {
            return Err(Error::corruption(
                "truncated Native S3 journal ExtentPtr table",
            ));
        };
        let encoded_len = match Codec::from_u8(codec_raw) {
            Some(Codec::Delta) => PTR_DELTA_BYTES,
            Some(Codec::Zero | Codec::Raw | Codec::Zstd) => PTR_INLINE_BYTES,
            None => {
                return Err(Error::corruption("unknown ExtentPtr codec in S3 journal"));
            }
        };
        let (head, rest) = bytes
            .split_at_checked(encoded_len)
            .ok_or_else(|| Error::corruption("truncated Native S3 journal ExtentPtr entry"))?;
        ptrs.push(ExtentPtr::decode(head)?);
        if ptrs.len() > MAX_FRAMES {
            return Err(Error::corruption(
                "Native S3 journal ExtentPtr count exceeds bound",
            ));
        }
        bytes = rest;
    }
    Ok(ptrs)
}

impl Entry {
    pub fn mutation(key: [u8; 32], description: &[u8]) -> Result<[u8; MUTATION_BYTES]> {
        let description_len =
            model::binary::checked_u32_len(description.len(), "journal_entry_description")?;
        let mut mutation = [0; MUTATION_BYTES];
        mutation[..4].copy_from_slice(super::OBJ2_MAGIC);
        mutation[4..36].copy_from_slice(&key);
        mutation[36..40].copy_from_slice(&description_len.to_be_bytes());
        mutation[40..].copy_from_slice(blake3::hash(description).as_bytes());
        Ok(mutation)
    }

    pub(super) fn decode_shared(record: &Record, mutation: &[u8]) -> Result<Self> {
        let bytes = record.payload_bytes();
        if mutation.len() != MUTATION_BYTES || &mutation[..4] != super::OBJ2_MAGIC {
            return Err(Error::corruption("unknown Native S3 publication record"));
        }
        let description_bytes = model::binary::read_u32_be(&mutation[36..40])? as usize;
        if !(4..=MAX_DESCRIPTOR_BYTES).contains(&description_bytes)
            || bytes != description_bytes as u64
        {
            return Err(Error::corruption(
                "Native S3 journal descriptor exceeds its bound",
            ));
        }
        Ok(Self {
            key_hash: model::binary::read_bytes::<32>(&mutation[4..36])?,
            description_bytes,
            description_hash: model::binary::read_bytes::<32>(&mutation[40..])?,
        })
    }

    pub(super) fn describe_with(
        &self,
        store: &Store,
        read: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<Descriptor> {
        let memory = store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let mut bytes = vec![0; self.description_bytes];
        read(&mut bytes)?;
        if *blake3::hash(&bytes).as_bytes() != self.description_hash {
            return Err(Error::corruption(
                "Native S3 journal descriptor digest differs",
            ));
        }
        let (object, source, root) = parse_descriptor(&bytes)?;
        if key_hash(object.dataset_id, &object.key) != self.key_hash {
            return Err(Error::corruption(
                "Native S3 journal descriptor identity differs",
            ));
        }
        let mut descriptor = Descriptor {
            object,
            source,
            root,
            memory,
        };
        drop(bytes);
        let source_bytes = descriptor.source.as_ref().map_or(0, |source| {
            source.bucket.capacity()
                + source.principal.capacity()
                + match &source.owner {
                    contracts::s3_events::S3EventOwner::Unverified => 0,
                    contracts::s3_events::S3EventOwner::Verified {
                        namespace,
                        bucket_generation,
                    } => namespace.capacity() + bucket_generation.capacity(),
                }
        });
        descriptor.memory.resize(
            descriptor.object.key.capacity()
                + descriptor.object.application_metadata.capacity()
                + descriptor.root.ptrs.capacity() * size_of::<ExtentPtr>()
                + source_bytes
                + 1024,
        )?;
        Ok(descriptor)
    }
}

pub(super) fn parse_descriptor(
    bytes: &[u8],
) -> Result<(ObjectInfo, Option<S3EventPublicationSource>, Root)> {
    let (size, contents) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    let flags = u32::from_be_bytes(*size);
    if flags & DESCRIPTOR_V2 == 0 {
        return Err(Error::corruption(
            "unsupported S3 approval descriptor version: DESCRIPTOR_V2 required",
        ));
    }
    let size = (flags & !(HAS_S3_SOURCE | DESCRIPTOR_V2 | HAS_MANIFEST | HAS_BINDING)) as usize;
    let (object, tail) = contents
        .split_at_checked(size)
        .filter(|_| size <= MAX_RESULT_BYTES)
        .ok_or_else(|| Error::corruption("Native S3 journal object descriptor length differs"))?;
    let object = decode_publication_result(object)?;
    let mut tail = BinaryReader::new(tail, "S3 approval descriptor");
    let source = if flags & HAS_S3_SOURCE != 0 {
        let kind = ObjectCreatedKind::from_tag(tail.read_u8()?)?;
        Some(S3EventPublicationSource::read_identity(&mut tail, kind)?)
    } else {
        None
    };
    let binding = if flags & HAS_BINDING != 0 {
        Some(RequestBinding {
            id: ChunkId(tail.read_bytes()?),
            fingerprint: ChunkId(tail.read_bytes()?),
        })
    } else {
        None
    };
    let root = if flags & HAS_MANIFEST != 0 {
        let id = model::binary::read_u128_be(tail.remaining())?;
        if tail.remaining().len() != 16 || id >> 127 != 1 || object.size == 0 {
            return Err(Error::corruption("invalid staged manifest identity"));
        }
        Root {
            binding,
            ptrs: Vec::new(),
            attempt: Some(OperationId(id)),
        }
    } else {
        let ptrs = decode_ptrs(tail.remaining())?;
        if object.size != ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum::<u64>()
            || object.size > contracts::MAX_BUFFERED_PUT_BYTES as u64
        {
            return Err(Error::corruption("invalid inline manifest length"));
        }
        Root {
            binding,
            ptrs,
            attempt: None,
        }
    };
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::corruption(
            "Native S3 journal descriptor is not a Blob",
        ));
    };
    if object.size != receipt.logical_bytes || object.content_hash != Some(receipt.content_hash) {
        return Err(Error::corruption(
            "Native S3 journal descriptor identity differs",
        ));
    }
    Ok((object, source, root))
}
