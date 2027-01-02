use super::filter::SubtreeMeta;
use crate::policy::{MediaClass, TierRole, compute_label_bloom, tier_bit};
use crate::rank::{build_ring, hash64_bytes};
use crate::replication::ReplicaTarget;
use contracts::replication::ReplicaId;
use model::splitmix64;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

const DEFAULT_DOMAIN: &str = "default";
const LEAF_VNODES_PER_WEIGHT: usize = 8;
const NODE_VNODES_PER_WEIGHT: usize = 2;
const BUCKET_VNODES_PER_WEIGHT: usize = 4;
const RACK_VNODES_PER_WEIGHT: usize = 4;
const ZONE_VNODES_PER_WEIGHT: usize = 8;
const MAX_LEAF_VNODES: usize = 64;
const MAX_NODE_VNODES: usize = 16;
const MAX_RACK_VNODES: usize = 32;
const MAX_SUBTREE_VNODES: usize = 64;

pub(super) type RingEntry = u64;

#[derive(Clone, Debug)]
pub(super) struct LeafEntry {
    pub(super) replica: ReplicaId,
    pub(super) label_bloom: u64,
    pub(super) free_bytes: u64,
    pub(super) target_idx: u32,
    pub(super) zone_id: u32,
    pub(super) rack_id: u32,
    pub(super) node_id: u32,
    pub(super) dev_start: u32,
    pub(super) dev_len: u16,
    pub(super) weight: u8,
    pub(super) media_class: MediaClass,
    pub(super) tier_role: TierRole,
    pub(super) primary_affinity: u8,
    pub(super) eligible_base: bool,
}

#[derive(Clone, Debug)]
pub(super) struct DomainNode {
    pub(super) id: u32,
    pub(super) meta: SubtreeMeta,
    pub(super) children: Range<u32>,
}

/// Precomputed `O(log N)` hierarchical placement tree built once per [`super::ClusterMap`] epoch.
#[derive(Clone, Debug)]
pub(super) struct HierarchicalTree {
    pub(super) zones: Vec<DomainNode>,
    pub(super) racks: Vec<DomainNode>,
    pub(super) buckets: Vec<DomainNode>,
    pub(super) nodes: Vec<DomainNode>,
    pub(super) leaves: Vec<LeafEntry>,
    pub(super) leaf_devices: Vec<u32>,
    pub(super) ring_entries: Vec<RingEntry>,
    pub(super) zone_ring: Range<u32>,
    pub(super) root_meta: SubtreeMeta,
    pub(super) total_zones: usize,
    pub(super) total_racks: usize,
    replica_to_leaf: Vec<(ReplicaId, u32)>,
    pub(super) node_to_id: BTreeMap<String, u32>,
    pub(super) zone_name_to_idx: BTreeMap<String, usize>,
}

type LeafList = Vec<(ReplicaId, u32)>;
type NodeMap<'a> = BTreeMap<&'a str, LeafList>;
type BucketMap<'a> = BTreeMap<(MediaClass, TierRole), NodeMap<'a>>;
type RackMap<'a> = BTreeMap<&'a str, BucketMap<'a>>;
type GroupedTargets<'a> = BTreeMap<&'a str, RackMap<'a>>;

struct DomainTables<'a> {
    explicit_zones: BTreeSet<&'a str>,
    node_to_id: BTreeMap<String, u32>,
    dev_to_id: BTreeMap<&'a str, u32>,
    grouped: GroupedTargets<'a>,
}

fn group_targets(targets: &[ReplicaTarget]) -> DomainTables<'_> {
    let mut explicit_zones = BTreeSet::<&str>::new();
    let mut node_to_id = BTreeMap::<String, u32>::new();
    let mut dev_to_id = BTreeMap::<&str, u32>::new();
    let mut grouped: GroupedTargets<'_> = BTreeMap::new();

    for (idx, t) in targets.iter().enumerate() {
        if let Some(explicit) = t.zone.as_deref() {
            explicit_zones.insert(explicit);
        }
        let z = t.zone.as_deref().unwrap_or(DEFAULT_DOMAIN);
        let r = t.rack.as_deref().unwrap_or(DEFAULT_DOMAIN);
        if !node_to_id.contains_key(t.node.as_str()) {
            node_to_id.insert(t.node.clone(), 0);
        }
        for dev in &t.backing_devices {
            dev_to_id.entry(dev.as_str()).or_insert(0);
        }
        grouped
            .entry(z)
            .or_default()
            .entry(r)
            .or_default()
            .entry((t.media_class, t.tier_role))
            .or_default()
            .entry(t.node.as_str())
            .or_default()
            .push((t.replica, idx as u32));
    }

    for (i, id) in node_to_id.values_mut().enumerate() {
        *id = i as u32;
    }
    for (i, id) in dev_to_id.values_mut().enumerate() {
        *id = i as u32;
    }

    DomainTables {
        explicit_zones,
        node_to_id,
        dev_to_id,
        grouped,
    }
}

struct TreeBuilder<'a> {
    targets: &'a [ReplicaTarget],
    explicit_zones: BTreeSet<&'a str>,
    node_to_id: BTreeMap<String, u32>,
    dev_to_id: BTreeMap<&'a str, u32>,
    zones: Vec<DomainNode>,
    zone_name_to_idx: BTreeMap<String, usize>,
    racks: Vec<DomainNode>,
    buckets: Vec<DomainNode>,
    nodes: Vec<DomainNode>,
    leaves: Vec<LeafEntry>,
    leaf_devices: Vec<u32>,
    ring_entries: Vec<RingEntry>,
    replica_to_leaf: Vec<(ReplicaId, u32)>,
    root_meta: SubtreeMeta,
}

#[derive(Clone, Copy)]
struct BucketCtx {
    zone_id: u32,
    rack_id: u32,
    bucket_hash: u64,
    media_class: MediaClass,
    tier_role: TierRole,
    tbit: u16,
}

impl<'a> TreeBuilder<'a> {
    fn push_zone(&mut self, zone_name: &str, rack_map: RackMap<'a>) {
        let zone_id = Self::idx_u32(self.zones.len());
        let zone_hash = hash64_bytes(0x5a4f_4e45, zone_name.as_bytes());
        let rack_start = Self::idx_u32(self.racks.len());
        let mut zone_meta = SubtreeMeta::empty(zone_hash);

        for (rack_name, bucket_map) in rack_map {
            let rack_meta = self.push_rack(zone_id, zone_hash, rack_name, bucket_map);
            zone_meta.absorb(&rack_meta);
        }

        let rack_end = Self::idx_u32(self.racks.len());
        zone_meta.ring = build_domain_ring(
            &mut self.ring_entries,
            &self.racks,
            rack_start..rack_end,
            zone_meta.total_weight,
            RACK_VNODES_PER_WEIGHT,
            MAX_RACK_VNODES,
        );
        self.root_meta.absorb(&zone_meta);
        if self.explicit_zones.contains(zone_name) {
            self.zone_name_to_idx
                .insert(zone_name.to_owned(), self.zones.len());
        }
        self.zones.push(DomainNode {
            id: zone_id,
            meta: zone_meta,
            children: rack_start..rack_end,
        });
    }

    fn push_rack(
        &mut self,
        zone_id: u32,
        zone_hash: u64,
        rack_name: &str,
        bucket_map: BucketMap<'a>,
    ) -> SubtreeMeta {
        let rack_id = Self::idx_u32(self.racks.len());
        let rack_hash = hash64_bytes(zone_hash ^ 0x5241_434b, rack_name.as_bytes());
        let bucket_start = Self::idx_u32(self.buckets.len());
        let mut rack_meta = SubtreeMeta::empty(rack_hash);

        for ((media_class, tier_role), node_map) in bucket_map {
            let bucket_meta = self.push_bucket(
                zone_id,
                rack_id,
                rack_hash,
                media_class,
                tier_role,
                node_map,
            );
            rack_meta.absorb(&bucket_meta);
        }

        let bucket_end = Self::idx_u32(self.buckets.len());
        rack_meta.ring = build_domain_ring(
            &mut self.ring_entries,
            &self.buckets,
            bucket_start..bucket_end,
            rack_meta.total_weight,
            BUCKET_VNODES_PER_WEIGHT,
            MAX_SUBTREE_VNODES,
        );
        self.racks.push(DomainNode {
            id: rack_id,
            meta: rack_meta.clone(),
            children: bucket_start..bucket_end,
        });
        rack_meta
    }

    fn push_bucket(
        &mut self,
        zone_id: u32,
        rack_id: u32,
        rack_hash: u64,
        media_class: MediaClass,
        tier_role: TierRole,
        node_map: NodeMap<'a>,
    ) -> SubtreeMeta {
        let tbit = tier_bit(media_class, tier_role);
        let bucket_hash = splitmix64(
            rack_hash
                ^ (((media_class as u64) << 8) | (tier_role as u64))
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15),
        );
        let node_start = Self::idx_u32(self.nodes.len());
        let mut bucket_meta = SubtreeMeta::empty(bucket_hash);

        let ctx = BucketCtx {
            zone_id,
            rack_id,
            bucket_hash,
            media_class,
            tier_role,
            tbit,
        };
        for (node_name, rep_list) in node_map {
            let node_meta = self.push_node(ctx, node_name, rep_list);
            bucket_meta.absorb(&node_meta);
        }

        let node_end = Self::idx_u32(self.nodes.len());
        let all_single_leaf =
            (node_start..node_end).all(|ni| self.nodes[ni as usize].children.len() == 1);
        bucket_meta.ring = if node_end - node_start <= 1 || bucket_meta.total_weight == 0 {
            0..0
        } else if all_single_leaf {
            let first_leaf = self.nodes[node_start as usize].children.start;
            let last_leaf = self.nodes[(node_end - 1) as usize].children.end;
            build_ring(&mut self.ring_entries, first_leaf..last_leaf, |l_idx| {
                let m = &self.nodes[(node_start + (l_idx - first_leaf)) as usize].meta;
                if m.total_weight == 0 {
                    return (0, 0);
                }
                (
                    m.id_hash,
                    ((m.total_weight as usize) * NODE_VNODES_PER_WEIGHT).clamp(4, MAX_NODE_VNODES),
                )
            })
        } else {
            build_domain_ring(
                &mut self.ring_entries,
                &self.nodes,
                node_start..node_end,
                bucket_meta.total_weight,
                NODE_VNODES_PER_WEIGHT,
                MAX_NODE_VNODES,
            )
        };
        self.buckets.push(DomainNode {
            id: u32::from(all_single_leaf),
            meta: bucket_meta.clone(),
            children: node_start..node_end,
        });
        bucket_meta
    }

    fn push_node(
        &mut self,
        ctx: BucketCtx,
        node_name: &str,
        mut rep_list: LeafList,
    ) -> SubtreeMeta {
        rep_list.sort_unstable_by_key(|(rep, _)| *rep);
        let node_id = self.node_to_id[node_name];
        let node_hash = hash64_bytes(ctx.bucket_hash ^ 0x4e4f_4445, node_name.as_bytes());
        let leaf_start = Self::idx_u32(self.leaves.len());
        let mut node_meta = SubtreeMeta::empty(node_hash);

        for (replica, target_idx) in rep_list {
            let target = &self.targets[target_idx as usize];
            let dev_start = Self::idx_u32(self.leaf_devices.len());
            for dev in &target.backing_devices {
                self.leaf_devices.push(self.dev_to_id[dev.as_str()]);
            }
            let lbl_bloom = compute_label_bloom(&target.labels);
            let free_bytes = target.free_bytes();
            let eligible_base = !target.draining && !target.unhealthy;
            if eligible_base {
                node_meta.total_weight = node_meta
                    .total_weight
                    .saturating_add(u32::from(target.weight));
                node_meta.tier_mask |= ctx.tbit;
                node_meta.label_bloom |= lbl_bloom;
                node_meta.max_free_bytes = node_meta.max_free_bytes.max(free_bytes);
                node_meta.max_primary_affinity =
                    node_meta.max_primary_affinity.max(target.primary_affinity);
            }
            self.replica_to_leaf
                .push((replica, Self::idx_u32(self.leaves.len())));
            self.leaves.push(LeafEntry {
                replica,
                label_bloom: lbl_bloom,
                free_bytes,
                target_idx,
                zone_id: ctx.zone_id,
                rack_id: ctx.rack_id,
                node_id,
                dev_start,
                dev_len: u16::try_from(target.backing_devices.len()).unwrap_or(u16::MAX),
                weight: target.weight,
                media_class: ctx.media_class,
                tier_role: ctx.tier_role,
                primary_affinity: target.primary_affinity,
                eligible_base,
            });
        }

        let leaf_end = Self::idx_u32(self.leaves.len());
        node_meta.ring = if leaf_end - leaf_start > 1 && node_meta.total_weight > 0 {
            build_ring(&mut self.ring_entries, leaf_start..leaf_end, |l_idx| {
                let leaf = &self.leaves[l_idx as usize];
                if !leaf.eligible_base {
                    return (0, 0);
                }
                let lh = hash64_bytes(node_hash ^ 0x4c45_4146, &leaf.replica.0);
                (
                    lh,
                    (usize::from(leaf.weight) * LEAF_VNODES_PER_WEIGHT).min(MAX_LEAF_VNODES),
                )
            })
        } else {
            0..0
        };
        self.nodes.push(DomainNode {
            id: node_id,
            meta: node_meta.clone(),
            children: leaf_start..leaf_end,
        });
        node_meta
    }

    #[inline]
    fn idx_u32(len: usize) -> u32 {
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    fn finish(mut self) -> HierarchicalTree {
        let zone_ring = build_domain_ring(
            &mut self.ring_entries,
            &self.zones,
            0..Self::idx_u32(self.zones.len()),
            self.root_meta.total_weight,
            ZONE_VNODES_PER_WEIGHT,
            MAX_SUBTREE_VNODES,
        );
        self.replica_to_leaf.sort_unstable_by_key(|(rep, _)| *rep);
        let total_zones = self.zones.len();
        let total_racks = self.racks.len();
        HierarchicalTree {
            zones: self.zones,
            racks: self.racks,
            buckets: self.buckets,
            nodes: self.nodes,
            leaves: self.leaves,
            leaf_devices: self.leaf_devices,
            ring_entries: self.ring_entries,
            zone_ring,
            root_meta: self.root_meta,
            total_zones,
            total_racks,
            replica_to_leaf: self.replica_to_leaf,
            node_to_id: self.node_to_id,
            zone_name_to_idx: self.zone_name_to_idx,
        }
    }
}

impl HierarchicalTree {
    pub(super) fn build(targets: &[ReplicaTarget]) -> Self {
        let tables = group_targets(targets);
        let total_zones = tables.grouped.len();
        let total_racks = tables.grouped.values().map(BTreeMap::len).sum();
        let mut builder = TreeBuilder {
            targets,
            explicit_zones: tables.explicit_zones,
            node_to_id: tables.node_to_id,
            dev_to_id: tables.dev_to_id,
            zones: Vec::with_capacity(total_zones),
            zone_name_to_idx: BTreeMap::new(),
            racks: Vec::with_capacity(total_racks),
            buckets: Vec::new(),
            nodes: Vec::new(),
            leaves: Vec::with_capacity(targets.len()),
            leaf_devices: Vec::new(),
            ring_entries: Vec::new(),
            replica_to_leaf: Vec::with_capacity(targets.len()),
            root_meta: SubtreeMeta::empty(0),
        };
        for (zone_name, rack_map) in tables.grouped {
            builder.push_zone(zone_name, rack_map);
        }
        builder.finish()
    }

    #[inline]
    pub(super) fn leaf_index(&self, replica: ReplicaId) -> Option<usize> {
        self.replica_to_leaf
            .binary_search_by_key(&replica, |(rep, _)| *rep)
            .ok()
            .map(|pos| self.replica_to_leaf[pos].1 as usize)
    }

    #[inline]
    pub(super) fn target_index(&self, replica: ReplicaId) -> Option<usize> {
        self.leaf_index(replica)
            .map(|idx| self.leaves[idx].target_idx as usize)
    }
}

fn build_domain_ring(
    ring_entries: &mut Vec<RingEntry>,
    domains: &[DomainNode],
    range: Range<u32>,
    parent_weight: u32,
    scale: usize,
    max_v: usize,
) -> Range<u32> {
    if range.end - range.start <= 1 || parent_weight == 0 {
        return 0..0;
    }
    build_ring(ring_entries, range, |idx| {
        let m = &domains[idx as usize].meta;
        if m.total_weight == 0 {
            return (0, 0);
        }
        (
            m.id_hash,
            ((m.total_weight as usize) * scale).clamp(16, max_v),
        )
    })
}

#[cfg(test)]
#[test]
fn owned_tree_preserves_order_domains_and_errors() {
    let mut ts = [
        (2u8, "n1", None, None, "d1"),
        (3, "n2", Some("za"), Some("r1"), "s"),
        (4, "n3", Some("zb"), Some("r1"), "d3"),
        (6, "n4", Some("zb"), Some("r2"), "s"),
    ]
    .map(|(id, n, z, r, d)| {
        let mut x = ReplicaTarget::local(ReplicaId([id; 16]), &[id; 16], 10_000);
        (x.node, x.zone, x.rack) = (n.into(), z.map(Into::into), r.map(Into::into));
        x.backing_devices = vec![d.into()];
        x
    });
    let (e, k) = (BTreeSet::new(), model::ChunkId([0; 32]));
    for t in [ts.to_vec(), ts.iter().rev().cloned().collect()] {
        let m = super::ClusterMap::build(1, t, BTreeMap::new()).unwrap();
        let mut p = crate::PlacementPolicy::default();
        let got = m.select_target_indices(k, 3, 1, &p, &e).unwrap();
        let r: Vec<_> = got.iter().map(|&i| m.targets()[i].replica.0[0]).collect();
        assert_eq!(r, [2, 4, 3]);
        for (z, ok) in [("default", false), ("zb", true)] {
            p.required_zone = Some(z.into());
            assert_eq!(m.select_target_indices(k, 2, 1, &p, &e).is_ok(), ok);
        }
    }
    (ts[1].replica, ts[1].node) = (ts[0].replica, String::new());
    assert!(super::ClusterMap::build(1, ts.to_vec(), BTreeMap::new()).is_err());
}
