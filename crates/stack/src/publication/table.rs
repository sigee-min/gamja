//! Exact owner image shared by the Raft catalog and embedded catalog.
use super::*;
use crate::engine::ResourceKind;
use contracts::table::ddl_publication::{Change, DirectDdlStore, Plan};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreparedTable<P> {
    pub reference: Preparation,
    pub plan: Plan,
    pub placement: P,
}

pub fn physical_id(schema: &contracts::table::TableSchema) -> PhysicalId {
    PhysicalId(format!(
        "{}/{}",
        schema.id,
        schema.incarnation_fingerprint()
    ))
}

pub fn descriptor<P: Serialize>(
    intent: Intent,
    region: &str,
    plan: &Plan,
    placement: &P,
) -> Result<Descriptor> {
    plan.target()?;
    let schema = &plan.schema;
    let incarnation = physical_id(schema);
    if intent.address.kind != ResourceKind::Table
        || intent.name.as_str() != schema.name
        || !match (&intent.mutation, &plan.change) {
            (Mutation::Create, Change::Create) => true,
            (Mutation::Update(id), Change::Stream(_)) | (Mutation::Delete(id), Change::Delete) => {
                id == &incarnation
            }
            _ => false,
        }
    {
        return Err(Error::conflict("table publication identity mismatch"));
    }
    let owner_digest = crate::canonical::digest(&("table/v1", plan, placement))
        .map_err(|_| Error::conflict("invalid table projection"))?;
    Ok(Descriptor {
        intent,
        region: region.to_owned(),
        incarnation,
        owner_digest,
    })
}

impl<P: Serialize> PreparedTable<P> {
    pub fn validate(&self) -> Result<()> {
        let d = &self.reference.descriptor;
        if descriptor(d.intent.clone(), &d.region, &self.plan, &self.placement)? != *d {
            return Err(Error::conflict("table publication binding changed"));
        }
        self.reference.validate_attempt()
    }
}

/// One plan per publish. Reconciliation instead uses the stored image, even
/// when the current request has a different plan or the name was recycled.
pub struct DirectTables<'a> {
    pub store: &'a dyn DirectDdlStore,
    pub plan: &'a Plan,
}

fn encode(image: &PreparedTable<()>) -> Result<Vec<u8>> {
    image.validate()?;
    serde_json::to_vec(image).map_err(|_| Error::conflict("invalid table publication"))
}

pub fn decode_direct(raw: &[u8]) -> Result<PreparedTable<()>> {
    let image: PreparedTable<()> =
        serde_json::from_slice(raw).map_err(|_| Error::corruption("invalid table publication"))?;
    image.validate()?;
    Ok(image)
}

impl PublicationParticipant for DirectTables<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<TransactWriteAction>> {
        if descriptor(d.intent.clone(), &d.region, self.plan, &())? != *d {
            return Err(Error::conflict("table plan changed"));
        }
        Ok(vec![])
    }
    fn prepare(&self, p: &Preparation) -> Result<()> {
        let image = PreparedTable {
            reference: p.clone(),
            plan: self.plan.clone(),
            placement: (),
        };
        self.store
            .stage_ddl(self.plan, p.decision, &encode(&image)?)
    }
    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        if let Some(raw) = self.store.ddl_image(p.decision)? {
            let image = decode_direct(&raw)?;
            if &image.reference != p {
                return Err(Error::conflict("table preparation changed"));
            }
            return self
                .store
                .settle_ddl(&image.plan, p.decision, &raw, outcome);
        }
        let image = PreparedTable {
            reference: p.clone(),
            plan: self.plan.clone(),
            placement: (),
        };
        self.store
            .settle_ddl(self.plan, p.decision, &encode(&image)?, outcome)
    }
    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        let page = self.store.pending_ddl(after, limit)?;
        let entries = page
            .images
            .iter()
            .map(|raw| decode_direct(raw).map(|i| i.reference))
            .collect::<Result<_>>()?;
        Ok(PendingPage {
            entries,
            next: page.next,
        })
    }
    fn released(&self, _: &Descriptor, id: DecisionId) -> Result<bool> {
        self.store.released_ddl(id)
    }
}
