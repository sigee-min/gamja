use super::*;

use contracts::{
    containers::Create,
    ownership::{Claims, ContainerClaim},
};

impl AuthzStore {
    pub fn namespace_incarnation(&self, ns: &str) -> Result<u64> {
        Claims::open(&self.tables)?.incarnation(ns)
    }

    pub fn container_count(&self, ns: &str) -> Result<u64> {
        Claims::open(&self.tables)?.count(ns)
    }

    pub fn reserve_container(
        &self,
        ns: &str,
        epoch: u64,
        request: Create,
    ) -> Result<ContainerClaim> {
        let id = self.namespace_incarnation(ns)?;
        Claims::open(&self.tables)?.reserve(ns, id, epoch, request)
    }
}
