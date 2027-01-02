//! Deterministic pool-capacity and growth/drain placement planner.

use super::{
    Change, MAX_POOLS, MAX_UNITS, NodeCapacity, Owner, Plan, Request, StorageKind, Target, Unit,
    pool_id, scope, valid_id,
};
use crate::rank::{MAX_WEIGHT, score};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
struct Candidate<'a> {
    index: usize,
    node_index: usize,
    id: [u8; 16],
    target: &'a Target,
    draining: bool,
    drain_store: bool,
    joining: bool,
    explicit_joining: bool,
}

struct ValidatedPools<'a> {
    candidates: Vec<Candidate<'a>>,
    by_pool: BTreeMap<&'a str, usize>,
    by_node: BTreeMap<&'a str, usize>,
    usage: Vec<u64>,
    nodes: Vec<NodeCapacity>,
}

struct PlanState<'a, 'u> {
    candidates: &'a [Candidate<'a>],
    by_pool: &'a BTreeMap<&'a str, usize>,
    max_growth_bytes: Option<u64>,
    usage: Vec<u64>,
    nodes: Vec<NodeCapacity>,
    stripes: BTreeMap<&'u str, scope::StripeReservations<'a>>,
    backing_devices: BTreeMap<String, BTreeSet<String>>,
    growth_bytes: u64,
}

fn is_store_scoped(current: Option<Candidate<'_>>, target: Candidate<'_>) -> bool {
    current.is_some_and(|source| source.drain_store || target.explicit_joining)
}

impl<'a, 'u> PlanState<'a, 'u> {
    fn reserve_stripe(&mut self, unit: &'u Unit, owner: &'a Target) {
        if unit.id.kind == StorageKind::BlockStripe {
            self.stripes
                .entry(unit.id.resource.as_str())
                .or_default()
                .reserve(owner);
        }
    }
    fn select_target(
        &self,
        unit: &Unit,
        current: Option<Candidate<'a>>,
        draining: bool,
        growing: bool,
    ) -> Result<Option<(Candidate<'a>, u64)>> {
        let stripe = (unit.id.kind == StorageKind::BlockStripe)
            .then(|| self.stripes.get(unit.id.resource.as_str()))
            .flatten();
        let current_target = current.map(|source| source.target);
        let eligible = self
            .candidates
            .iter()
            .copied()
            .filter(|candidate| {
                let scoped = is_store_scoped(current, *candidate);
                !candidate.draining
                    && current.is_none_or(|source| {
                        source.index != candidate.index
                            && (!scoped
                                || scope::allows_store_move(source.target, candidate.target))
                    })
                    && candidate.target.protocols.contains(&unit.id.kind)
                    && (unit.id.kind != StorageKind::BlockStripe
                        || ((!growing && !scoped)
                            || candidate.target.block_shards.contains(&unit.id.shard))
                            && stripe.is_none_or(|reserved| {
                                reserved.allows(candidate.target, current_target, scoped)
                            }))
            })
            .filter_map(|candidate| {
                let reserved = self.usage[candidate.index].checked_add(unit.bytes)?;
                (reserved <= candidate.target.capacity_bytes).then_some((candidate, reserved))
            });

        let exhausted = || {
            Error::ResourceExhausted(
                format!(
                    "no eligible Pool can reserve {} bytes for {:?}",
                    unit.bytes, unit.id
                )
                .into(),
            )
        };
        if self.max_growth_bytes.is_some() {
            let key = unit.id.rank_key(unit.lane);
            let rank = |candidate: Candidate<'a>| {
                (
                    score(key, candidate.id, candidate.target.weight),
                    candidate.id,
                )
            };
            if let Some(current) = current.filter(|_| !draining) {
                // Include the source even when it has no spare copy capacity.
                let source = (current, self.usage[current.index]);
                let Some(winner) = eligible
                    .chain(std::iter::once(source))
                    .max_by_key(|(candidate, _)| rank(*candidate))
                else {
                    return Ok(None);
                };
                if winner.0.index == current.index || !winner.0.joining {
                    return Ok(None);
                }
                return Ok(Some(winner));
            }
            return eligible
                .max_by_key(|(candidate, _)| rank(*candidate))
                .map(Some)
                .ok_or_else(exhausted);
        }

        eligible
            .min_by(|(a, a_used), (b, b_used)| {
                let a_node = &self.nodes[a.node_index];
                let b_node = &self.nodes[b.node_index];
                fraction_cmp(
                    a_node.reserved + unit.bytes,
                    a_node.capacity,
                    b_node.reserved + unit.bytes,
                    b_node.capacity,
                )
                .then_with(|| {
                    fraction_cmp(
                        *a_used,
                        a.target.capacity_bytes,
                        *b_used,
                        b.target.capacity_bytes,
                    )
                })
                .then_with(|| a.target.pool.cmp(&b.target.pool))
            })
            .map(Some)
            .ok_or_else(exhausted)
    }

    fn apply_unit(&mut self, unit: &'u Unit) -> Result<Option<(usize, u64, bool)>> {
        let current = unit
            .current
            .as_ref()
            .map(|owner| self.candidates[self.by_pool[owner.pool.as_str()]]);
        let draining = current.is_some_and(|pool| pool.draining);
        let growing = current.is_some() && !draining;
        if growing
            && self.max_growth_bytes.is_none_or(|max_move_bytes| {
                current.is_some_and(|pool| pool.joining)
                    || unit.bytes > max_move_bytes - self.growth_bytes
            })
        {
            return Ok(None);
        }
        let Some((target, reserved)) = self.select_target(unit, current, draining, growing)? else {
            return Ok(None);
        };
        let epoch = unit
            .current
            .as_ref()
            .map(|owner| {
                owner
                    .epoch
                    .checked_add(1)
                    .ok_or(Error::InvalidArgument("owner epoch cannot advance".into()))
            })
            .transpose()?
            .unwrap_or(1);
        if growing {
            self.growth_bytes += unit.bytes;
        }
        // Source and destination remain charged until durable cutover.
        self.usage[target.index] = reserved;
        self.nodes[target.node_index].reserved += unit.bytes;
        self.reserve_stripe(unit, target.target);
        let store_scoped = is_store_scoped(current, target);
        if store_scoped {
            for pool in current.into_iter().chain(std::iter::once(target)) {
                if !self.backing_devices.contains_key(pool.target.pool.as_str()) {
                    let devices = pool.target.backing_devices.iter().cloned().collect();
                    self.backing_devices
                        .insert(pool.target.pool.clone(), devices);
                }
            }
        }
        Ok(Some((target.index, epoch, store_scoped)))
    }
}

impl Request {
    fn validate_pools(&self) -> Result<ValidatedPools<'_>> {
        let explicit_joining = self.growth.as_ref().map(|growth| &growth.joining_stores);
        let mut candidates = Vec::with_capacity(self.pools.len());
        let mut by_pool = BTreeMap::new();
        let mut by_node = BTreeMap::new();
        let mut usage = Vec::with_capacity(self.pools.len());
        let mut nodes = Vec::<NodeCapacity>::new();
        for (index, target) in self.pools.iter().enumerate() {
            let id = pool_id(&target.pool)?;
            let devices = &target.backing_devices;
            if !valid_id(&target.node)
                || devices.len() > MAX_POOLS
                || devices
                    .iter()
                    .enumerate()
                    .any(|(i, device)| !valid_id(device) || devices[..i].contains(device))
                || target.capacity_bytes == 0
                || target.unavailable_bytes > target.capacity_bytes
                || target.protocols.is_empty()
                || target.protocols.len() > 3
                || !(1..=MAX_WEIGHT).contains(&target.weight)
                || target.block_shards.len() > 128
                || target.block_shards.iter().any(|shard| *shard >= 65_536)
                || by_pool.insert(target.pool.as_str(), index).is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement Pool".into(),
                ));
            }
            let node_index = *by_node.entry(target.node.as_str()).or_insert_with(|| {
                let next = nodes.len();
                nodes.push(NodeCapacity::default());
                next
            });
            nodes[node_index].capacity = nodes[node_index]
                .capacity
                .checked_add(target.capacity_bytes)
                .ok_or(Error::InvalidArgument(
                    "node capacity exceeds 64-bit bytes".into(),
                ))?;
            usage.push(target.unavailable_bytes);
            candidates.push(Candidate {
                index,
                node_index,
                id,
                target,
                draining: false,
                drain_store: self.drain_stores.contains(&target.pool),
                joining: false,
                explicit_joining: explicit_joining
                    .is_some_and(|joining| joining.contains(&target.pool)),
            });
        }
        Ok(ValidatedPools {
            candidates,
            by_pool,
            by_node,
            usage,
            nodes,
        })
    }

    fn resolve_joining_stores(
        &self,
        by_pool: &BTreeMap<&str, usize>,
        by_node: &BTreeMap<&str, usize>,
        draining: &[bool],
    ) -> Result<Option<Vec<bool>>> {
        self.growth
            .as_ref()
            .map(|growth| {
                let stores = scope::stores(
                    &self.pools,
                    by_pool,
                    by_node,
                    &growth.joining_nodes,
                    &growth.joining_stores,
                )?;
                if !stores.iter().any(|&selected| selected)
                    || growth.max_move_bytes == 0
                    || stores
                        .iter()
                        .zip(draining)
                        .any(|(&joining, &draining)| joining && draining)
                {
                    return Err(Error::InvalidArgument(
                        "invalid growth membership or move budget".into(),
                    ));
                }
                Ok(stores)
            })
            .transpose()
    }

    fn validate_units(&self, units: &[Unit], validated: &mut ValidatedPools<'_>) -> Result<()> {
        let mut seen = BTreeSet::new();
        let mut lanes = BTreeSet::new();
        for unit in units {
            if !valid_id(&unit.id.resource) || unit.bytes == 0 || !seen.insert(&unit.id) {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate placement unit".into(),
                ));
            }
            if self.growth.is_some()
                && unit.id.kind == StorageKind::BlockStripe
                && (unit.lane.is_none() || pool_id(&unit.id.resource).is_err())
            {
                return Err(Error::InvalidArgument(
                    "Block growth needs a valid volume ID and stripe lane".into(),
                ));
            }
            if let Some(lane) = unit.lane
                && (unit.id.kind != StorageKind::BlockStripe
                    || lane > 1
                    || !lanes.insert((&unit.id.resource, lane)))
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate CSI stripe lane".into(),
                ));
            }
            if let Some(current) = &unit.current {
                let candidate = validated
                    .by_pool
                    .get(current.pool.as_str())
                    .map(|&index| validated.candidates[index])
                    .filter(|candidate| candidate.target.protocols.contains(&unit.id.kind))
                    .ok_or(Error::InvalidArgument(
                        "current owner is absent or incompatible".into(),
                    ))?;
                if current.epoch == 0 {
                    return Err(Error::InvalidArgument("owner epoch must be nonzero".into()));
                }
                let reserved = &mut validated.usage[candidate.index];
                *reserved = reserved
                    .checked_add(unit.bytes)
                    .filter(|used| *used <= candidate.target.capacity_bytes)
                    .ok_or_else(|| {
                        Error::ResourceExhausted("current Pool reservations exceed capacity".into())
                    })?;
            }
        }
        for candidate in &validated.candidates {
            // Every Pool's reservation is bounded by its share of this capacity.
            validated.nodes[candidate.node_index].reserved += validated.usage[candidate.index];
        }
        Ok(())
    }

    pub(super) fn plan(mut self) -> Result<Plan> {
        if self.revision == 0
            || self.pools.is_empty()
            || self.pools.len() > MAX_POOLS
            || self.units.len() > MAX_UNITS
        {
            return Err(Error::InvalidArgument(
                "invalid placement inventory bounds or revision".into(),
            ));
        }

        let mut units = std::mem::take(&mut self.units);
        let mut validated = self.validate_pools()?;
        let draining = scope::stores(
            &self.pools,
            &validated.by_pool,
            &validated.by_node,
            &self.drain_nodes,
            &self.drain_stores,
        )?;
        let joining =
            self.resolve_joining_stores(&validated.by_pool, &validated.by_node, &draining)?;
        for (index, candidate) in validated.candidates.iter_mut().enumerate() {
            candidate.draining = draining[index];
            candidate.joining = joining.as_ref().is_some_and(|flags| flags[index]);
        }
        self.validate_units(&units, &mut validated)?;

        // Place large reservations first. The stable ID order makes retries deterministic.
        units.sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));

        let mut state = PlanState {
            candidates: &validated.candidates,
            by_pool: &validated.by_pool,
            max_growth_bytes: self.growth.as_ref().map(|growth| growth.max_move_bytes),
            usage: validated.usage,
            nodes: validated.nodes,
            stripes: BTreeMap::new(),
            backing_devices: BTreeMap::new(),
            growth_bytes: 0,
        };
        for unit in &units {
            if let Some(current) = &unit.current {
                let owner = validated.candidates[validated.by_pool[current.pool.as_str()]].target;
                state.reserve_stripe(unit, owner);
            }
        }
        let planned = units
            .iter()
            .map(|unit| state.apply_unit(unit))
            .collect::<Result<Vec<_>>>()?;
        let backing_devices = state.backing_devices;
        drop(state.stripes);
        let mut changes = Vec::with_capacity(planned.iter().flatten().count());
        for (unit, planned) in units.into_iter().zip(planned) {
            if let Some((target, epoch, store_scoped)) = planned {
                let target = &self.pools[target];
                changes.push(Change {
                    id: unit.id,
                    bytes: unit.bytes,
                    source: unit.current,
                    target: Owner {
                        pool: target.pool.clone(),
                        epoch,
                    },
                    target_node: target.node.clone(),
                    store_scoped,
                });
            }
        }
        Ok(Plan {
            revision: self.revision,
            changes,
            backing_devices,
            growth: self.growth.is_some(),
        })
    }
}

fn fraction_cmp(a: u64, a_total: u64, b: u64, b_total: u64) -> std::cmp::Ordering {
    (u128::from(a) * u128::from(b_total)).cmp(&(u128::from(b) * u128::from(a_total)))
}

#[cfg(test)]
mod tests {
    use super::super::plan_bytes;

    #[test]
    fn indexed_plan_preserves_order_ties_and_validation() {
        let p1 = "00000000000000000000000000000001";
        let p2 = "00000000000000000000000000000002";
        let a = format!(
            r#"{{"revision":1,"pools":[{{"pool":"{p1}","node":"n1","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}},{{"pool":"{p2}","node":"n2","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}}],"units":[{{"id":{{"protocol":"s3","resource":"r1","shard":0}},"bytes":40,"current":null,"lane":null}},{{"id":{{"protocol":"s3","resource":"r2","shard":0}},"bytes":40,"current":null,"lane":null}}]}}"#
        );
        let b = format!(
            r#"{{"revision":1,"pools":[{{"pool":"{p2}","node":"n2","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}},{{"pool":"{p1}","node":"n1","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}}],"units":[{{"id":{{"protocol":"s3","resource":"r2","shard":0}},"bytes":40,"current":null,"lane":null}},{{"id":{{"protocol":"s3","resource":"r1","shard":0}},"bytes":40,"current":null,"lane":null}}]}}"#
        );
        let pa = plan_bytes(a.as_bytes()).unwrap();
        let pb = plan_bytes(b.as_bytes()).unwrap();
        assert_eq!(
            serde_json::to_string(&pa).unwrap(),
            serde_json::to_string(&pb).unwrap()
        );
        assert_eq!(pa.changes[0].target.pool, p1);
        assert_eq!(pa.changes[1].target.pool, p2);
        let dup = format!(
            r#"{{"revision":1,"pools":[{{"pool":"{p1}","node":"n1","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}},{{"pool":"{p1}","node":"n2","capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}}],"units":[]}}"#
        );
        assert!(plan_bytes(dup.as_bytes()).is_err());
    }

    #[test]
    fn reservation_keys_cover_stripes_store_scope_and_errors() {
        let (p1, p2, p3) = (
            "00000000000000000000000000000001",
            "00000000000000000000000000000002",
            "00000000000000000000000000000003",
        );
        let drain = format!(
            r#"{{"revision":1,"pools":[{{"pool":"{p1}","node":"n1","backing_devices":["d1"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["block"],"block_shards":[0,1]}},{{"pool":"{p2}","node":"n1","backing_devices":["d2"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["block"],"block_shards":[0,1]}},{{"pool":"{p3}","node":"n2","backing_devices":["d3"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["block"],"block_shards":[0,1]}}],"drain_stores":["{p1}"],"units":[{{"id":{{"protocol":"block","resource":"{p1}","shard":0}},"bytes":40,"current":{{"pool":"{p1}","epoch":1}},"lane":0}},{{"id":{{"protocol":"block","resource":"{p1}","shard":1}},"bytes":40,"current":{{"pool":"{p2}","epoch":1}},"lane":1}},{{"id":{{"protocol":"block","resource":"{p2}","shard":0}},"bytes":40,"current":{{"pool":"{p1}","epoch":1}},"lane":0}}]}}"#
        );
        let plan = plan_bytes(drain.as_bytes()).unwrap();
        assert_eq!(plan.changes.len(), 2);
        assert!(plan.changes.iter().all(|c| c.store_scoped));
        assert_eq!(plan.changes[0].target.pool, p3);
        assert_eq!(plan.changes[1].target.pool, p2);
        assert_eq!(plan.backing_devices.len(), 3);
        assert!(plan.backing_devices[p1].contains("d1") && plan.backing_devices[p2].contains("d2"));
        assert!(plan.backing_devices[p3].contains("d3"));
        for bad in [
            format!(
                r#"{{"revision":1,"pools":[{{"pool":"{p1}","node":"n1","backing_devices":["d1"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}},{{"pool":"{p2}","node":"n1","backing_devices":["d1"],"capacity_bytes":100,"unavailable_bytes":0,"protocols":["s3"]}}],"drain_stores":["{p1}"],"units":[{{"id":{{"protocol":"s3","resource":"r1","shard":0}},"bytes":10,"current":{{"pool":"{p1}","epoch":1}},"lane":null}}]}}"#
            ),
            format!(
                r#"{{"revision":1,"pools":[{{"pool":"{p1}","node":"n1","capacity_bytes":50,"unavailable_bytes":0,"protocols":["s3"]}},{{"pool":"{p2}","node":"n2","capacity_bytes":50,"unavailable_bytes":0,"protocols":["s3"]}}],"drain_nodes":["n1"],"units":[{{"id":{{"protocol":"s3","resource":"r1","shard":0}},"bytes":30,"current":{{"pool":"{p1}","epoch":1}},"lane":null}},{{"id":{{"protocol":"s3","resource":"r2","shard":0}},"bytes":30,"current":{{"pool":"{p1}","epoch":1}},"lane":null}}]}}"#
            ),
        ] {
            assert!(plan_bytes(bad.as_bytes()).is_err());
        }
    }
}
