use std::{borrow::Borrow, cmp::Ordering, fmt, sync::Arc};

const MIN_KEYS: usize = 16;
const MAX_KEYS: usize = MIN_KEYS * 2;

#[derive(Clone, Debug)]
enum Node<K, V> {
    Leaf {
        keys: Vec<K>,
        vals: Vec<V>,
    },
    Internal {
        keys: Vec<K>,
        children: Vec<Arc<Node<K, V>>>,
    },
}

impl<K, V> Node<K, V> {
    fn key_len(&self) -> usize {
        match self {
            Self::Leaf { keys, .. } | Self::Internal { keys, .. } => keys.len(),
        }
    }
}

/// Persistent ordered map backed by a copy-on-write B+tree with `Arc` structural sharing.
///
/// Cloning is `O(1)` (a single root `Arc` refcount bump). Single-key mutations copy only the
/// `O(log N)` root-to-leaf path (`<= 4` nodes for 65,536 entries), leaving all unaffected
/// subtrees shared across immutable snapshot versions.
pub(crate) struct PersistentMap<K, V> {
    root: Option<Arc<Node<K, V>>>,
    len: usize,
}

impl<K, V> Clone for PersistentMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            len: self.len,
        }
    }
}

impl<K, V> Default for PersistentMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for PersistentMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for PersistentMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        match (&self.root, &other.root) {
            (None, None) => true,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => true,
            _ => self.iter().eq(other.iter()),
        }
    }
}

impl<K: Eq, V: Eq> Eq for PersistentMap<K, V> {}

impl<K: Ord + Clone, V: Clone> FromIterator<(K, V)> for PersistentMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (k, v) in iter {
            map.insert(k, v);
        }
        map
    }
}

impl<K, V> PersistentMap<K, V> {
    pub(crate) const fn new() -> Self {
        Self { root: None, len: 0 }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        let mut cur = self.root.as_deref()?;
        loop {
            match cur {
                Node::Leaf { keys, vals } => {
                    let pos = keys.binary_search_by(|k| k.borrow().cmp(key)).ok()?;
                    return Some(&vals[pos]);
                }
                Node::Internal { keys, children } => {
                    let idx = keys.partition_point(|k| k.borrow() <= key);
                    cur = &children[idx];
                }
            }
        }
    }

    pub(crate) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        self.get(key).is_some()
    }

    pub(crate) fn first_key_value(&self) -> Option<(&K, &V)> {
        let mut cur = self.root.as_deref()?;
        loop {
            match cur {
                Node::Leaf { keys, vals } => {
                    return Some((keys.first()?, vals.first()?));
                }
                Node::Internal { children, .. } => {
                    cur = children.first()?;
                }
            }
        }
    }

    pub(crate) fn last_key_value(&self) -> Option<(&K, &V)> {
        let mut cur = self.root.as_deref()?;
        loop {
            match cur {
                Node::Leaf { keys, vals } => {
                    return Some((keys.last()?, vals.last()?));
                }
                Node::Internal { children, .. } => {
                    cur = children.last()?;
                }
            }
        }
    }

    pub(crate) fn insert(&mut self, key: K, val: V) -> Option<V>
    where
        K: Ord + Clone,
        V: Clone,
    {
        let Some(root_arc) = self.root.as_mut() else {
            self.root = Some(Arc::new(Node::Leaf {
                keys: vec![key],
                vals: vec![val],
            }));
            self.len = 1;
            return None;
        };

        let res = insert_into(Arc::make_mut(root_arc), key, val);
        if res.replaced.is_none() {
            self.len += 1;
        }
        if let Some(split) = res.split
            && let Some(left) = self.root.take()
        {
            self.root = Some(Arc::new(Node::Internal {
                keys: vec![split.sep],
                children: vec![left, Arc::new(split.right)],
            }));
        }
        res.replaced
    }

    pub(crate) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q> + Ord + Clone,
        Q: Ord + ?Sized,
        V: Clone,
    {
        if !self.contains_key(key) {
            return None;
        }
        let root_arc = self.root.as_mut()?;
        let removed = remove_from(Arc::make_mut(root_arc), key);
        if removed.is_some() {
            self.len -= 1;
            let collapse = match self.root.as_deref() {
                Some(Node::Leaf { keys, .. }) if keys.is_empty() => CollapseRoot::Empty,
                Some(Node::Internal { keys, .. }) if keys.is_empty() => CollapseRoot::PromoteChild,
                _ => CollapseRoot::None,
            };
            match collapse {
                CollapseRoot::None => {}
                CollapseRoot::Empty => {
                    self.root = None;
                }
                CollapseRoot::PromoteChild => {
                    if let Some(root_arc) = self.root.as_mut()
                        && let Node::Internal { children, .. } = Arc::make_mut(root_arc)
                        && let Some(only) = children.pop()
                    {
                        self.root = Some(only);
                    }
                }
            }
        }
        removed
    }

    pub(crate) fn pop_first(&mut self) -> Option<(K, V)>
    where
        K: Ord + Clone,
        V: Clone,
    {
        let first_key = self.first_key_value()?.0.clone();
        self.remove(&first_key).map(|v| (first_key, v))
    }

    pub(crate) fn iter(&self) -> Iter<'_, K, V> {
        let mut stack = Vec::new();
        if let Some(root) = self.root.as_deref() {
            push_leftmost(&mut stack, root);
        }
        Iter { stack }
    }

    pub(crate) fn rev_iter(&self) -> RevIter<'_, K, V> {
        let mut stack = Vec::new();
        if let Some(root) = self.root.as_deref() {
            push_rightmost(&mut stack, root);
        }
        RevIter { stack }
    }

    /// Iterate all entries whose key compares `>=` the target bound (`cmp(k) != Ordering::Less`).
    pub(crate) fn range_from_by(&self, cmp: impl Fn(&K) -> Ordering) -> Iter<'_, K, V> {
        let mut stack = Vec::new();
        let Some(mut cur) = self.root.as_deref() else {
            return Iter { stack };
        };
        loop {
            match cur {
                Node::Leaf { keys, .. } => {
                    let pos = keys.partition_point(|k| cmp(k).is_lt());
                    if pos < keys.len() {
                        stack.push((cur, pos));
                    }
                    break;
                }
                Node::Internal { keys, children } => {
                    let idx = keys.partition_point(|k| cmp(k).is_lt());
                    if idx + 1 < children.len() {
                        stack.push((cur, idx + 1));
                    }
                    cur = &children[idx];
                }
            }
        }
        Iter { stack }
    }

    pub(crate) fn range_from<Q>(&self, start_inclusive: &Q) -> Iter<'_, K, V>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        self.range_from_by(|k| k.borrow().cmp(start_inclusive))
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }

    pub(crate) fn rev_values(&self) -> impl Iterator<Item = &V> {
        self.rev_iter().map(|(_, v)| v)
    }
}

enum CollapseRoot {
    None,
    Empty,
    PromoteChild,
}

struct SplitNode<K, V> {
    sep: K,
    right: Node<K, V>,
}

struct InsertResult<K, V> {
    replaced: Option<V>,
    split: Option<SplitNode<K, V>>,
}

fn insert_into<K: Ord + Clone, V: Clone>(
    node: &mut Node<K, V>,
    key: K,
    val: V,
) -> InsertResult<K, V> {
    match node {
        Node::Leaf { keys, vals } => match keys.binary_search(&key) {
            Ok(pos) => InsertResult {
                replaced: Some(std::mem::replace(&mut vals[pos], val)),
                split: None,
            },
            Err(pos) => {
                keys.insert(pos, key);
                vals.insert(pos, val);
                if keys.len() > MAX_KEYS {
                    let right_keys = keys.split_off(MIN_KEYS);
                    let right_vals = vals.split_off(MIN_KEYS);
                    let sep = right_keys[0].clone();
                    InsertResult {
                        replaced: None,
                        split: Some(SplitNode {
                            sep,
                            right: Node::Leaf {
                                keys: right_keys,
                                vals: right_vals,
                            },
                        }),
                    }
                } else {
                    InsertResult {
                        replaced: None,
                        split: None,
                    }
                }
            }
        },
        Node::Internal { keys, children } => {
            let idx = keys.partition_point(|k| *k <= key);
            let res = insert_into(Arc::make_mut(&mut children[idx]), key, val);
            if let Some(split) = res.split {
                keys.insert(idx, split.sep);
                children.insert(idx + 1, Arc::new(split.right));
                if keys.len() > MAX_KEYS {
                    let right_keys = keys.split_off(MIN_KEYS + 1);
                    let right_children = children.split_off(MIN_KEYS + 1);
                    if let Some(promoted) = keys.pop() {
                        return InsertResult {
                            replaced: res.replaced,
                            split: Some(SplitNode {
                                sep: promoted,
                                right: Node::Internal {
                                    keys: right_keys,
                                    children: right_children,
                                },
                            }),
                        };
                    }
                }
            }
            InsertResult {
                replaced: res.replaced,
                split: None,
            }
        }
    }
}

fn remove_from<K, Q, V>(node: &mut Node<K, V>, key: &Q) -> Option<V>
where
    K: Borrow<Q> + Ord + Clone,
    Q: Ord + ?Sized,
    V: Clone,
{
    match node {
        Node::Leaf { keys, vals } => {
            let pos = keys.binary_search_by(|k| k.borrow().cmp(key)).ok()?;
            keys.remove(pos);
            Some(vals.remove(pos))
        }
        Node::Internal { keys, children } => {
            let idx = keys.partition_point(|k| k.borrow() <= key);
            let removed = remove_from(Arc::make_mut(&mut children[idx]), key);
            if removed.is_some() && children[idx].key_len() < MIN_KEYS {
                rebalance_child(keys, children, idx);
            }
            removed
        }
    }
}

fn rebalance_child<K: Clone, V: Clone>(
    keys: &mut Vec<K>,
    children: &mut Vec<Arc<Node<K, V>>>,
    idx: usize,
) {
    if idx > 0 && children[idx - 1].key_len() > MIN_KEYS {
        let (left_slice, right_slice) = children.split_at_mut(idx);
        let left = Arc::make_mut(&mut left_slice[idx - 1]);
        let child = Arc::make_mut(&mut right_slice[0]);
        match (left, child) {
            (Node::Leaf { keys: lk, vals: lv }, Node::Leaf { keys: ck, vals: cv }) => {
                if let (Some(k), Some(v)) = (lk.pop(), lv.pop()) {
                    ck.insert(0, k);
                    cv.insert(0, v);
                    keys[idx - 1] = ck[0].clone();
                }
            }
            (
                Node::Internal {
                    keys: lk,
                    children: lc,
                },
                Node::Internal {
                    keys: ck,
                    children: cc,
                },
            ) => {
                if let (Some(borrowed_key), Some(borrowed_child)) = (lk.pop(), lc.pop()) {
                    let sep = std::mem::replace(&mut keys[idx - 1], borrowed_key);
                    ck.insert(0, sep);
                    cc.insert(0, borrowed_child);
                }
            }
            _ => unreachable!("B+tree siblings always have equal depth"),
        }
        return;
    }

    if idx + 1 < children.len() && children[idx + 1].key_len() > MIN_KEYS {
        let (left_slice, right_slice) = children.split_at_mut(idx + 1);
        let child = Arc::make_mut(&mut left_slice[idx]);
        let right = Arc::make_mut(&mut right_slice[0]);
        match (child, right) {
            (Node::Leaf { keys: ck, vals: cv }, Node::Leaf { keys: rk, vals: rv }) => {
                ck.push(rk.remove(0));
                cv.push(rv.remove(0));
                keys[idx] = rk[0].clone();
            }
            (
                Node::Internal {
                    keys: ck,
                    children: cc,
                },
                Node::Internal {
                    keys: rk,
                    children: rc,
                },
            ) => {
                let borrowed_key = rk.remove(0);
                let borrowed_child = rc.remove(0);
                let sep = std::mem::replace(&mut keys[idx], borrowed_key);
                ck.push(sep);
                cc.push(borrowed_child);
            }
            _ => unreachable!("B+tree siblings always have equal depth"),
        }
        return;
    }

    let left_idx = idx.saturating_sub(1);
    let sep = keys.remove(left_idx);
    let right_arc = children.remove(left_idx + 1);
    let right_owned = Arc::unwrap_or_clone(right_arc);
    let left = Arc::make_mut(&mut children[left_idx]);
    match (left, right_owned) {
        (Node::Leaf { keys: lk, vals: lv }, Node::Leaf { keys: rk, vals: rv }) => {
            lk.extend(rk);
            lv.extend(rv);
        }
        (
            Node::Internal {
                keys: lk,
                children: lc,
            },
            Node::Internal {
                keys: rk,
                children: rc,
            },
        ) => {
            lk.push(sep);
            lk.extend(rk);
            lc.extend(rc);
        }
        _ => unreachable!("B+tree siblings always have equal depth"),
    }
}

pub(crate) struct Iter<'a, K, V> {
    stack: Vec<(&'a Node<K, V>, usize)>,
}

fn push_leftmost<'a, K, V>(stack: &mut Vec<(&'a Node<K, V>, usize)>, mut cur: &'a Node<K, V>) {
    loop {
        match cur {
            Node::Leaf { .. } => {
                stack.push((cur, 0));
                break;
            }
            Node::Internal { children, .. } => {
                if children.len() > 1 {
                    stack.push((cur, 1));
                }
                cur = &children[0];
            }
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (node, pos) = self.stack.last_mut()?;
            match *node {
                Node::Leaf { keys, vals } => {
                    if *pos < keys.len() {
                        let i = *pos;
                        *pos += 1;
                        return Some((&keys[i], &vals[i]));
                    }
                    self.stack.pop();
                }
                Node::Internal { children, .. } => {
                    if *pos < children.len() {
                        let child = &children[*pos];
                        *pos += 1;
                        push_leftmost(&mut self.stack, child);
                    } else {
                        self.stack.pop();
                    }
                }
            }
        }
    }
}

pub(crate) struct RevIter<'a, K, V> {
    stack: Vec<(&'a Node<K, V>, usize)>,
}

fn push_rightmost<'a, K, V>(stack: &mut Vec<(&'a Node<K, V>, usize)>, mut cur: &'a Node<K, V>) {
    loop {
        match cur {
            Node::Leaf { keys, .. } => {
                stack.push((cur, keys.len()));
                break;
            }
            Node::Internal { children, .. } => {
                let last = children.len() - 1;
                if last > 0 {
                    stack.push((cur, last));
                }
                cur = &children[last];
            }
        }
    }
}

impl<'a, K, V> Iterator for RevIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (node, rem) = self.stack.last_mut()?;
            match *node {
                Node::Leaf { keys, vals } => {
                    if *rem > 0 {
                        *rem -= 1;
                        let i = *rem;
                        return Some((&keys[i], &vals[i]));
                    }
                    self.stack.pop();
                }
                Node::Internal { children, .. } => {
                    if *rem > 0 {
                        *rem -= 1;
                        let child = &children[*rem];
                        push_rightmost(&mut self.stack, child);
                    } else {
                        self.stack.pop();
                    }
                }
            }
        }
    }
}
