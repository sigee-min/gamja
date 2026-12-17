//! Deterministic bidirectional `k = 32` tree topology for 10,000+ node control-plane fanout
//! and aggregated liveness reporting (`unsafe_code` forbidden at crate level).

use serde::{Deserialize, Serialize};

/// Maximum branching factor at every tier of the control-plane overlay tree.
pub const TREE_FANOUT: usize = 32;

const L1_CAP: usize = TREE_FANOUT;
const L2_CAP: usize = TREE_FANOUT * (TREE_FANOUT - 1); // 992 (<= 1,024)
const L3_CAP: usize = L2_CAP * TREE_FANOUT; // 31,744 (total 32 + 992 + 31,744 = 32,768)
const L2_START: usize = L1_CAP;
const L3_START: usize = L2_START + L2_CAP; // 1,024
const L4_START: usize = L3_START + L3_CAP; // 32,768

/// Computed position of one live node inside the deterministic `k = 32` overlay tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePosition {
    /// 1-based depth from the controller (`1` = direct controller hop, max `3` up to 32,768 nodes).
    pub depth: u8,
    /// Primary upstream parent node ID (`None` means direct controller connection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_node_id: Option<String>,
    /// Deterministic secondary upstream parent on primary parent failure (`None` for direct L1 roots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_parent_node_id: Option<String>,
    /// Direct downstream child node IDs assigned to this node (`len() <= TREE_FANOUT`).
    #[serde(default)]
    pub children_node_ids: Vec<String>,
}

fn find_node_index(sorted_live_nodes: &[String], self_node_id: &str) -> Option<usize> {
    sorted_live_nodes
        .binary_search_by(|candidate| candidate.as_str().cmp(self_node_id))
        .ok()
        .or_else(|| sorted_live_nodes.iter().position(|id| id == self_node_id))
}

fn collect_children(
    sorted_live_nodes: &[String],
    child_level_start: usize,
    child_level_end: usize,
    self_offset_in_level: usize,
    parent_level_width: usize,
) -> Vec<String> {
    let n = sorted_live_nodes.len();
    let end = n.min(child_level_end);
    if end <= child_level_start {
        return Vec::new();
    }
    let mut children = Vec::new();
    let mut idx = child_level_start + self_offset_in_level;
    while idx < end {
        children.push(sorted_live_nodes[idx].clone());
        idx += parent_level_width;
    }
    children
}

/// Compute `self_node_id`'s deterministic `k = 32` tree position over `sorted_live_nodes`.
///
/// - `N <= 32`: depth 1 direct path (`parent_node_id = None`, `children = []`).
/// - `33..=1_024`: depth 2 (`32` L1 roots, `<= 31` L2 children per root).
/// - `1_025..=32_768`: depth 3 (`L1 = 32`, `L2 = 992`, `L3 <= 31_744`, branching `<= 32`).
pub fn compute_tree_position(
    sorted_live_nodes: &[String],
    self_node_id: &str,
) -> Option<TreePosition> {
    let n = sorted_live_nodes.len();
    if n == 0 {
        return None;
    }
    let idx = find_node_index(sorted_live_nodes, self_node_id)?;

    if n <= TREE_FANOUT {
        return Some(TreePosition {
            depth: 1,
            parent_node_id: None,
            fallback_parent_node_id: None,
            children_node_ids: Vec::new(),
        });
    }

    if idx < L1_CAP {
        return Some(TreePosition {
            depth: 1,
            parent_node_id: None,
            fallback_parent_node_id: None,
            children_node_ids: collect_children(sorted_live_nodes, L2_START, L3_START, idx, L1_CAP),
        });
    }

    if idx < L3_START {
        let offset = idx - L2_START;
        let parent_idx = offset % L1_CAP;
        let fallback_idx = (parent_idx + 1) % L1_CAP;
        return Some(TreePosition {
            depth: 2,
            parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
            fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
            children_node_ids: collect_children(
                sorted_live_nodes,
                L3_START,
                L4_START,
                offset,
                L2_CAP,
            ),
        });
    }

    if idx < L4_START {
        let offset = idx - L3_START;
        let parent_offset = offset % L2_CAP;
        let parent_idx = L2_START + parent_offset;
        let fallback_idx = L2_START + ((parent_offset + 1) % L2_CAP);
        let l5_start = L4_START + L3_CAP * TREE_FANOUT;
        return Some(TreePosition {
            depth: 3,
            parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
            fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
            children_node_ids: collect_children(
                sorted_live_nodes,
                L4_START,
                l5_start,
                offset,
                L3_CAP,
            ),
        });
    }

    // General deterministic fallback for clusters exceeding 32,768 nodes.
    let mut depth: u8 = 4;
    let mut prev_start = L3_START;
    let mut prev_cap = L3_CAP;
    let mut cur_start = L4_START;
    let mut cur_cap = prev_cap.saturating_mul(TREE_FANOUT);
    loop {
        let next_start = cur_start.saturating_add(cur_cap);
        if idx < next_start || cur_cap == usize::MAX {
            let offset = idx - cur_start;
            let parent_offset = offset % prev_cap;
            let parent_idx = prev_start + parent_offset;
            let fallback_idx = prev_start + ((parent_offset + 1) % prev_cap);
            let next_cap = cur_cap.saturating_mul(TREE_FANOUT);
            let children = collect_children(
                sorted_live_nodes,
                next_start,
                next_start.saturating_add(next_cap),
                offset,
                cur_cap,
            );
            return Some(TreePosition {
                depth,
                parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
                fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
                children_node_ids: children,
            });
        }
        depth = depth.saturating_add(1);
        prev_start = cur_start;
        prev_cap = cur_cap;
        cur_start = next_start;
        cur_cap = prev_cap.saturating_mul(TREE_FANOUT);
    }
}

