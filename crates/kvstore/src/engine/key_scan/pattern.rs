//! Redis SCAN patterns operate on arbitrary bytes, including non-UTF-8 keys.

use super::schema::MAX_KEY_BYTES;

enum Token {
    Star,
    Any,
    Literal(u8),
    Class(usize),
}

#[derive(Default)]
struct Class([u64; 4]);

impl Class {
    fn insert(&mut self, byte: u8) {
        self.0[usize::from(byte / 64)] |= 1 << (byte % 64);
    }

    fn contains(&self, byte: u8) -> bool {
        #[cfg(test)]
        PROBES.update(|n| n + 1);
        self.0[usize::from(byte / 64)] & (1 << (byte % 64)) != 0
    }

    // Consume the closing bracket only on success. An unmatched '[' is literal.
    fn parse<'a>(mut rest: &'a [u8], failed: &mut FailedPaths<'a>) -> Option<(Self, &'a [u8])> {
        #[cfg(test)]
        PARSES.update(|n| n + 1);
        let negate = rest.starts_with(b"^");
        rest = &rest[usize::from(negate)..];
        #[cfg(test)]
        VISITS.update(|n| n + usize::from(negate));
        failed.advance_to(rest);
        let mut probe = *failed;
        let mut mask = Self::default();
        while !rest.is_empty() {
            probe.advance_to(rest);
            if probe.starts_here() {
                break;
            }
            if let [b']', tail @ ..] = rest {
                #[cfg(test)]
                VISITS.update(|n| n + 1);
                if negate {
                    for word in &mut mask.0 {
                        *word = !*word;
                    }
                }
                return Some((mask, tail));
            }
            let (range, tail) = Self::item(rest);
            for byte in range {
                mask.insert(byte);
            }
            rest = tail;
        }
        failed.offsets |= 1;
        None
    }

    // A nonempty class item consumes at most four bytes (escaped start, '-', end).
    fn item(rest: &[u8]) -> (std::ops::RangeInclusive<u8>, &[u8]) {
        let bytes = match rest {
            [b'\\', _, ..] => &rest[1..],
            _ => rest,
        };
        let item = match bytes {
            [start, b'-', end, tail @ ..] if *end != b']' => (*start..=*end, tail),
            _ => (bytes[0]..=bytes[0], &bytes[1..]),
        };
        #[cfg(test)]
        VISITS.update(|n| n + rest.len() - item.1.len());
        item
    }
}

// Bit i marks a known failing class body at rest[i..]. Each failed path
// advances deterministically by one item, so only four offsets can be live.
// A speculative parse stops on joining any failed path. Thus failed probes
// visit disjoint item starts, and successful probes consume disjoint spans.
#[derive(Clone, Copy, Default)]
struct FailedPaths<'a> {
    rest: &'a [u8],
    offsets: u8,
}

impl<'a> FailedPaths<'a> {
    fn starts_here(&self) -> bool {
        self.offsets & 1 != 0
    }

    fn advance_to(&mut self, target: &'a [u8]) {
        if self.offsets == 0 {
            self.rest = target;
            return;
        }
        while self.rest.len() > target.len() {
            if self.starts_here() {
                let (_, tail) = Class::item(self.rest);
                self.offsets |= 1 << (self.rest.len() - tail.len());
            }
            self.offsets >>= 1;
            self.rest = &self.rest[1..];
        }
    }
}

#[derive(Default)]
pub(super) struct ScanPattern {
    tokens: Vec<Token>,
    classes: Vec<Class>,
    min_len: usize,
}

impl ScanPattern {
    pub(super) fn compile(mut rest: &[u8]) -> Self {
        let mut pattern = Self::default();
        let mut failed = FailedPaths::default();
        while let Some((&byte, tail)) = rest.split_first() {
            #[cfg(test)]
            VISITS.update(|n| n + 1);
            rest = tail;
            if byte == b'*' {
                if !matches!(pattern.tokens.last(), Some(Token::Star)) {
                    pattern.tokens.push(Token::Star);
                }
                continue;
            }
            // Each non-star consumes one key byte. Even with interleaved stars,
            // no legal key can require more than 2 * MAX_KEY_BYTES + 1 tokens.
            pattern.min_len += 1;
            if pattern.min_len > MAX_KEY_BYTES {
                break;
            }
            let token = match byte {
                b'?' => Token::Any,
                b'\\' if !rest.is_empty() => {
                    #[cfg(test)]
                    VISITS.update(|n| n + 1);
                    let literal = rest[0];
                    rest = &rest[1..];
                    Token::Literal(literal)
                }
                b'[' => {
                    if let Some((mask, tail)) = Class::parse(rest, &mut failed) {
                        rest = tail;
                        pattern.classes.push(mask);
                        Token::Class(pattern.classes.len() - 1)
                    } else {
                        Token::Literal(byte)
                    }
                }
                _ => Token::Literal(byte),
            };
            pattern.tokens.push(token);
        }
        pattern
    }

    pub(super) fn matches(&self, key: &[u8]) -> bool {
        if key.len() < self.min_len || key.len() > MAX_KEY_BYTES {
            return false;
        }
        let (mut p, mut t) = (0, 0);
        let mut star = None;
        while t < key.len() {
            let matched = match self.tokens.get(p) {
                Some(Token::Star) => {
                    p += 1;
                    if p == self.tokens.len() {
                        return true;
                    }
                    star = Some((p, t));
                    continue;
                }
                Some(Token::Any) => true,
                Some(Token::Literal(byte)) => *byte == key[t],
                Some(Token::Class(index)) => self.classes[*index].contains(key[t]),
                None => false,
            };
            if matched {
                p += 1;
                t += 1;
            } else if let Some((resume, offset)) = star {
                p = resume;
                t = offset + 1;
                star = Some((p, t));
            } else {
                return false;
            }
        }
        matches!(&self.tokens[p..], [] | [Token::Star])
    }
}

#[cfg(test)]
thread_local! {
    static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
