use std::collections::{BTreeMap, BTreeSet};

use hex_literal::hex;

use super::*;

/// A key that is its own position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
struct Key(Position);

impl MerkleKey for Key {
    fn position(&self) -> Position {
        self.0
    }
}

impl MerkleValue for u64 {
    fn digest(&self) -> Digest {
        Sha256::digest(self.to_le_bytes()).into()
    }
}

/// The key whose first bits are `bits`, and the rest zero.
fn key(bits: &str) -> Key {
    let mut position = [0; 32];
    for (index, bit) in bits.bytes().enumerate() {
        if bit == b'1' {
            position[index >> 3] |= 0x80 >> (index & 7);
        }
    }
    Key(position)
}

fn leaf(key: Key, value: u64) -> Digest {
    hash_leaf(&key.0, &value.digest())
}

/// Keys spread over the whole tree.
fn keys(count: u64) -> Vec<Key> {
    (0..count)
        .map(|index| Key(Sha256::digest(index.to_le_bytes()).into()))
        .collect()
}

fn filled(keys: &[Key]) -> MerkleMap<Key, u64> {
    (0..).zip(keys).map(|(value, &key)| (key, value)).collect()
}

#[test]
fn a_subtree_with_one_entry_is_its_leaf() {
    let (a, b, c) = (key("000"), key("010"), key("110"));
    let mut map = MerkleMap::new();
    assert_eq!(map.root(), [0; 32]);

    map.insert(a, 1_u64);
    assert_eq!(map.root(), leaf(a, 1));

    map.insert(c, 3);
    assert_eq!(map.root(), hash_branch(&leaf(a, 1), &leaf(c, 3)));

    map.insert(b, 2);
    let left = hash_branch(&leaf(a, 1), &leaf(b, 2));
    assert_eq!(map.root(), hash_branch(&left, &leaf(c, 3)));
}

/// The expected root was computed outside this crate.
#[test]
fn a_known_root() {
    let map: MerkleMap<_, u64> = [(key("000"), 1), (key("010"), 2), (key("110"), 3)]
        .into_iter()
        .collect();
    assert_eq!(
        map.root(),
        hex!("ed7805a2070a44adc9f3f053aafc0775dfb60e3e92b7ab415dc41af8287cd105")
    );
}

#[test]
fn entries_that_share_a_prefix_hash_with_the_empty_subtrees_beside_it() {
    let (a, b) = (key("0010"), key("0011"));
    let map: MerkleMap<_, u64> = [(a, 1), (b, 2)].into_iter().collect();

    let mut expected = hash_branch(&leaf(a, 1), &leaf(b, 2));
    expected = hash_branch(&EMPTY_DIGEST, &expected);
    expected = hash_branch(&expected, &EMPTY_DIGEST);
    expected = hash_branch(&expected, &EMPTY_DIGEST);
    assert_eq!(map.root(), expected);
}

#[test]
fn keys_that_differ_in_their_last_bit_are_kept_apart() {
    let (a, mut b) = (Key([0xff; 32]), Key([0xff; 32]));
    b.0[31] = 0xfe;
    let collected: MerkleMap<_, u64> = [(a, 1), (b, 2)].into_iter().collect();
    let mut inserted = MerkleMap::new();
    inserted.insert(a, 1);
    inserted.insert(b, 2);

    assert_eq!(collected, inserted);
    for map in [collected, inserted] {
        assert_eq!((map.get(&a), map.get(&b)), (Some(&1), Some(&2)));
    }
}

#[test]
fn the_last_value_of_a_repeated_key_is_kept() {
    let (a, b) = (key("0"), key("1"));
    let map: MerkleMap<_, u64> = [(a, 1), (b, 2), (a, 3)].into_iter().collect();
    assert_eq!((map.get(&a), map.get(&b)), (Some(&3), Some(&2)));
}

#[test]
fn the_root_does_not_depend_on_the_insertion_order() {
    let keys = keys(100);
    let map = filled(&keys);
    let mut reversed = MerkleMap::new();
    for (value, &key) in (0..).zip(&keys).collect::<Vec<_>>().into_iter().rev() {
        reversed.insert(key, 0);
        reversed.insert(key, value);
    }
    assert_eq!(reversed.root(), map.root());

    reversed.insert(keys[7], 1_000);
    assert_ne!(reversed.root(), map.root());
    assert_eq!(reversed.get(&keys[7]), Some(&1_000));
}

#[test]
fn a_clone_does_not_see_later_writes() {
    let keys = keys(20);
    let mut map = filled(&keys);
    let (before, root) = (map.clone(), map.root());
    map.insert(keys[3], 1_000);

    assert_eq!(before.get(&keys[3]), Some(&3));
    assert_eq!(before.root(), root);
}

#[test]
fn a_map_is_stored_as_a_btree_map() {
    let keys = keys(40);
    let map = filled(&keys);
    let std: BTreeMap<Key, u64> = (0..).zip(&keys).map(|(value, &key)| (key, value)).collect();

    let bytes = borsh::to_vec(&map).unwrap();
    assert_eq!(bytes, borsh::to_vec(&std).unwrap());
    assert_eq!(
        borsh::from_slice::<MerkleMap<Key, u64>>(&bytes).unwrap(),
        map
    );
}

#[test]
fn a_map_used_as_a_set_is_stored_as_a_btree_set() {
    let keys = keys(40);
    let set: MerkleMap<Key, ()> = keys.iter().map(|&key| (key, ())).collect();
    let std: BTreeSet<Key> = keys.into_iter().collect();

    assert_eq!(borsh::to_vec(&set).unwrap(), borsh::to_vec(&std).unwrap());
}

#[test]
fn repeated_or_unordered_keys_do_not_decode() {
    let (a, b) = (key("0"), key("1"));
    for entries in [[(a, 1_u64), (a, 2)], [(b, 1), (a, 2)]] {
        let bytes = borsh::to_vec(&entries.to_vec()).unwrap();
        assert!(borsh::from_slice::<MerkleMap<Key, u64>>(&bytes).is_err());
    }
}
