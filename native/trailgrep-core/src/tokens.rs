//! Hash ASCII leaves in one batch per chunk. A NUL separates leaves, so a
//! numeric pair cannot cross a field boundary. Python handles all other leaves.
//!
//! The keys are those `rows._add_all_tokens` adds for the same values: every run of
//! ASCII letters and digits in lower case, unless it is longer than `MAX_TOKEN`, and
//! `a.b` for two neighbouring runs of at most `SHORT_NUMBER` digits each.
use std::collections::HashSet;

/// The longest token that is indexed: `_MAX_TOKEN` of `rows.py`.
const MAX_TOKEN: usize = 254;
/// The most digits of a number that makes a pair key with its neighbour.
const SHORT_NUMBER: usize = 3;

pub fn hashes(values: &[u8]) -> Vec<u8> {
    let mut hashes = HashSet::new();
    let mut lower = [0u8; MAX_TOKEN];
    let mut pair = [0u8; 2 * SHORT_NUMBER + 1];
    for leaf in values.split(|b| *b == 0) {
        let mut previous = 0;
        for word in leaf.split(|b| !b.is_ascii_alphanumeric()).filter(|w| !w.is_empty()) {
            if word.len() > lower.len() {
                previous = 0;
                continue;
            }
            let token = &mut lower[..word.len()];
            token.copy_from_slice(word);
            token.make_ascii_lowercase();
            hashes.insert(crc32fast::hash(token));
            if word.len() <= SHORT_NUMBER && word.iter().all(u8::is_ascii_digit) {
                if previous != 0 {
                    let end = previous + 1 + word.len();
                    pair[previous] = b'.';
                    pair[previous + 1..end].copy_from_slice(word);
                    hashes.insert(crc32fast::hash(&pair[..end]));
                }
                previous = word.len();
                pair[..previous].copy_from_slice(word);
            } else {
                previous = 0;
            }
        }
    }
    let mut bytes = Vec::with_capacity(4 * hashes.len());
    for hash in hashes {
        bytes.extend_from_slice(&hash.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_and_boundaries() {
        let input = format!("Aa-1..23_4\0\0{} 8 {} 9", "Y".repeat(254), "x".repeat(255));
        let actual: HashSet<_> = hashes(input.as_bytes()).chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect();
        let expected = ["aa", "1", "23", "4", "1.23", "23.4", &"y".repeat(254), "8", "9"];
        assert_eq!(actual, expected.iter().map(|key| crc32fast::hash(key.as_bytes())).collect());
    }
}
