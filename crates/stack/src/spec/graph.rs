//! Dependencies are expressed as JSON-pointer resource addresses. A reference
//! keeps the originating field's pointer so errors never depend on traversal
//! order or on ambiguous logical names that occur in multiple resource kinds.

use super::{SpecError, SpecErrorKind, validate::pointer};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Graph {
    nodes: BTreeMap<String, Vec<Edge>>,
    references: Vec<Reference>,
}

struct Reference {
    owner: Option<String>,
    target: String,
    path: String,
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
        self.references.push(Reference {
            owner: owner.map(str::to_owned),
            target: pointer(kind, logical),
            path: path.to_owned(),
        });
    }

    pub fn check(mut self, errors: &mut Vec<SpecError>) -> BTreeMap<String, Vec<String>> {
        for reference in self.references {
            if !self.nodes.contains_key(&reference.target) {
                errors.push(SpecError::new(
                    &reference.path,
                    SpecErrorKind::UnresolvedReference,
                    format!("no resource at {}", reference.target),
                ));
            } else if let Some(owner) = reference.owner
                && let Some(edges) = self.nodes.get_mut(&owner)
            {
                edges.push(Edge {
                    target: reference.target,
                    path: reference.path,
                });
            }
        }
        self.nodes.values_mut().for_each(|edges| {
            edges.sort_by(|a, b| (&a.target, &a.path).cmp(&(&b.target, &b.path)));
        });
        check_cycles(&self.nodes, errors);
        self.nodes
            .into_iter()
            .map(|(path, edges)| {
                let mut targets = edges.into_iter().map(|e| e.target).collect::<Vec<_>>();
                targets.dedup();
                (path, targets)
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
