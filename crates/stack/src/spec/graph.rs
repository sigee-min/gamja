//! Dependencies are expressed as JSON-pointer resource addresses. A reference
//! keeps the originating field's pointer so errors never depend on traversal
//! order or on ambiguous logical names that occur in multiple resource kinds.

use super::{
    SpecError, SpecErrorKind,
    validate::{ValidatedResource, pointer},
};
use crate::engine::ResourceAddr;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Graph {
    nodes: BTreeMap<String, Vec<Edge>>,
    outputs: Vec<Edge>,
}

struct Edge {
    target: String,
    path: String,
}

impl Graph {
    pub fn add(&mut self, resource: &str) {
        self.nodes.entry(resource.to_owned()).or_default();
    }

    pub fn reference(&mut self, owner: Option<&str>, kind: &str, logical: &str, path: &str) {
        let edges = owner
            .and_then(|path| self.nodes.get_mut(path))
            .unwrap_or(&mut self.outputs);
        edges.push(Edge {
            target: pointer(kind, logical),
            path: path.to_owned(),
        });
    }

    pub fn check(
        mut self,
        mut errors: Vec<SpecError>,
    ) -> Result<Vec<ValidatedResource>, Vec<SpecError>> {
        let addresses: BTreeMap<_, _> = self
            .nodes
            .keys()
            .map(|path| (path.clone(), ResourceAddr::from_spec_path(path)))
            .collect();
        for edges in self.nodes.values_mut().chain([&mut self.outputs]) {
            edges.retain(|edge| {
                let found = addresses.contains_key(&edge.target);
                if !found {
                    errors.push(SpecError::new(
                        &edge.path,
                        SpecErrorKind::UnresolvedReference,
                        format!("no resource at {}", edge.target),
                    ));
                }
                found
            });
            edges.sort_by(|a, b| (&a.target, &a.path).cmp(&(&b.target, &b.path)));
        }
        check_cycles(&self.nodes, &mut errors);
        let mut output_keys = BTreeSet::new();
        for (path, addr) in &addresses {
            if let Some(addr) = addr
                && let Some(key) = crate::outputs::reserved_keys(addr)
                    .into_iter()
                    .find(|key| !output_keys.insert(key.clone()))
            {
                errors.push(SpecError::new(
                    path,
                    SpecErrorKind::InvalidName,
                    format!("duplicate output key {key}"),
                ));
            }
        }
        if !errors.is_empty() {
            errors.sort_by(|a, b| a.path.cmp(&b.path));
            return Err(errors);
        }
        let addr_of = |path: &str| {
            addresses[path].clone().ok_or_else(|| {
                vec![SpecError::new(
                    path,
                    SpecErrorKind::InvalidName,
                    "invalid resource address",
                )]
            })
        };
        self.nodes
            .into_iter()
            .map(|(path, mut edges)| {
                edges.dedup_by(|a, b| a.target == b.target);
                Ok(ValidatedResource {
                    addr: addr_of(&path)?,
                    path,
                    deps: edges
                        .iter()
                        .map(|edge| addr_of(&edge.target))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect()
    }
}

/// Iterative DFS: an edge to an active ancestor is a cycle, while a visited
/// node outside the active path is a valid shared dependency. No call-stack
/// depth depends on untrusted input, including an over-limit spec.
fn check_cycles(nodes: &BTreeMap<String, Vec<Edge>>, errors: &mut Vec<SpecError>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mark {
        Active,
        Finished,
    }

    let mut marks = BTreeMap::new();
    for root in nodes.keys() {
        if marks.contains_key(root.as_str()) {
            continue;
        }
        marks.insert(root.as_str(), Mark::Active);
        let mut stack = vec![(root.as_str(), 0)];
        while let Some((node, next)) = stack.last_mut() {
            let Some(edge) = nodes[*node].get(*next) else {
                marks.insert(*node, Mark::Finished);
                stack.pop();
                continue;
            };
            *next += 1;
            match marks.get(edge.target.as_str()) {
                Some(Mark::Active) => errors.push(SpecError::new(
                    &edge.path,
                    SpecErrorKind::DependencyCycle,
                    format!("dependency cycle through {}", edge.target),
                )),
                Some(Mark::Finished) => {}
                None => {
                    marks.insert(edge.target.as_str(), Mark::Active);
                    stack.push((edge.target.as_str(), 0));
                }
            }
        }
    }
}
