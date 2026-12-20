//! Post-Quantum Pubkey Table Deduplication Codec & Verifier
//! for Solana TxV2 (SIMD-0759) + Witness Separation (SIMD-0781).
//!
//! Replaces repeated raw PQ public keys (1,312 B for ML-DSA-44 or 897 B for FN-DSA-512)
//! inside an Entry, Slot, or 4-Slot Leader-Turn witness bundle with 2-byte u16 indices
//! into a canonical, sorted, bounded, SHA-256-committed PqPubkeyTable.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;

/// Maximum unique PQ pubkeys permitted per dedup table (DoS bound, strictly <= u16::MAX).
pub const MAX_PUBKEY_TABLE_ENTRIES: usize = 4096;

const DOMAIN_PUBKEY_TABLE: &[u8] = b"SOLANA_SIMD0781_PQ_PK_TABLE_V1";
const DOMAIN_WITNESS_BUNDLE: &[u8] = b"SOLANA_SIMD0781_WITNESS_BUNDLE_V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PqScheme {
    MlDsa44 = 0x01,
    FnDsa512 = 0x02,
}

impl PqScheme {
    pub fn from_u8(v: u8) -> Result<Self, DedupError> {
        match v {
            0x01 => Ok(Self::MlDsa44),
            0x02 => Ok(Self::FnDsa512),
            other => Err(DedupError::UnknownScheme(other)),
        }
    }

    pub const fn pubkey_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::FnDsa512 => 897,
        }
    }

    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::FnDsa512 => 666,
        }
    }

    /// SIMD-0759 inline typed witness size: [scheme: 1B || bump: 1B || pubkey || sig]
    pub const fn inline_witness_len(self) -> usize {
        1 + 1 + self.pubkey_len() + self.sig_len()
    }

    /// Indexed witness size: [scheme: 1B || bump: 1B || table_idx: 2B u16 LE || sig]
    pub const fn indexed_witness_len(self) -> usize {
        1 + 1 + 2 + self.sig_len()
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "mldsa44",
            Self::FnDsa512 => "fndsa512",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupError {
    UnknownScheme(u8),
    TruncatedWire,
    TableTooLarge { count: usize, max: usize },
    InvalidPubkeyLen { expected: usize, got: usize },
    InvalidSigLen { expected: usize, got: usize },
    DuplicatePubkey { index: usize },
    NonCanonicalOrder { index: usize },
    InvalidIndex { index: u16, table_len: usize },
    UnreferencedPubkey { index: usize },
    WitnessRootMismatch,
    SchemeMismatch { expected: PqScheme, got: PqScheme },
}

impl fmt::Display for DedupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for DedupError {}

/// Inline SIMD-0759 typed witness prior to pubkey deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlinePqWitness {
    pub scheme: PqScheme,
    pub bump: u8,
    pub pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Deduplicated witness referencing a canonical PqPubkeyTable by 2-byte u16 index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPqWitness {
    pub scheme: PqScheme,
    pub bump: u8,
    pub table_index: u16,
    pub signature: Vec<u8>,
}

/// Canonical, sorted, duplicate-free PQ public key table for an entry or slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPubkeyTable {
    pub scheme: PqScheme,
    pub pubkeys: Vec<Vec<u8>>,
}

impl PqPubkeyTable {
    pub fn wire_len(&self) -> usize {
        // [scheme: 1B][count: 2B LE] + count * pubkey_len
        3 + self.pubkeys.len() * self.scheme.pubkey_len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), DedupError> {
        if self.pubkeys.len() > MAX_PUBKEY_TABLE_ENTRIES {
            return Err(DedupError::TableTooLarge {
                count: self.pubkeys.len(),
                max: MAX_PUBKEY_TABLE_ENTRIES,
            });
        }
        out.push(self.scheme as u8);
        let count = self.pubkeys.len() as u16;
        out.extend_from_slice(&count.to_le_bytes());
        let expected = self.scheme.pubkey_len();
        for pk in &self.pubkeys {
            if pk.len() != expected {
                return Err(DedupError::InvalidPubkeyLen {
                    expected,
                    got: pk.len(),
                });
            }
            out.extend_from_slice(pk);
        }
        Ok(())
    }

    pub fn decode_from(buf: &[u8]) -> Result<(Self, usize), DedupError> {
        if buf.len() < 3 {
            return Err(DedupError::TruncatedWire);
        }
        let scheme = PqScheme::from_u8(buf[0])?;
        let count = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        if count > MAX_PUBKEY_TABLE_ENTRIES {
            return Err(DedupError::TableTooLarge {
                count,
                max: MAX_PUBKEY_TABLE_ENTRIES,
            });
        }
        let pk_len = scheme.pubkey_len();
        let total = 3 + count * pk_len;
        if buf.len() < total {
            return Err(DedupError::TruncatedWire);
        }
        let mut pubkeys: Vec<Vec<u8>> = Vec::with_capacity(count);
        let mut offset = 3;
        for i in 0..count {
            let pk = &buf[offset..offset + pk_len];
            if i > 0 {
                let prev = pubkeys[i - 1].as_slice();
                match prev.cmp(pk) {
                    std::cmp::Ordering::Equal => {
                        return Err(DedupError::DuplicatePubkey { index: i });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(DedupError::NonCanonicalOrder { index: i });
                    }
                    std::cmp::Ordering::Less => {}
                }
            }
            pubkeys.push(pk.to_vec());
            offset += pk_len;
        }
        Ok((Self { scheme, pubkeys }, total))
    }

    /// Deterministic SHA-256 commitment to the canonical table wire bytes.
    pub fn table_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DOMAIN_PUBKEY_TABLE);
        h.update([self.scheme as u8]);
        h.update((self.pubkeys.len() as u16).to_le_bytes());
        for pk in &self.pubkeys {
            h.update(pk);
        }
        h.finalize().into()
    }

    /// O(1) lookup by u16 index.
    #[inline]
    pub fn get(&self, idx: u16) -> Result<&[u8], DedupError> {
        self.pubkeys
            .get(idx as usize)
            .map(|v| v.as_slice())
            .ok_or(DedupError::InvalidIndex {
                index: idx,
                table_len: self.pubkeys.len(),
            })
    }
}

/// Complete deduplicated witness bundle for an Entry or Slot,
/// committed via deterministic SHA-256 witness_root (SIMD-0781).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeduplicatedWitnessBundle {
    pub table: PqPubkeyTable,
    pub witnesses: Vec<IndexedPqWitness>,
    pub witness_root: [u8; 32],
}

impl DeduplicatedWitnessBundle {
    /// Encode a slice of inline SIMD-0759 witnesses into a canonical deduplicated bundle.
    pub fn encode(scheme: PqScheme, inline: &[InlinePqWitness]) -> Result<Self, DedupError> {
        let pk_len = scheme.pubkey_len();
        let sig_len = scheme.sig_len();

        // Collect unique pubkeys and sort lexicographically for deterministic canonical ordering.
        let mut unique_pks: Vec<&[u8]> = Vec::with_capacity(inline.len());
        let mut seen: HashMap<&[u8], ()> = HashMap::with_capacity(inline.len());
        for w in inline {
            if w.scheme != scheme {
                return Err(DedupError::SchemeMismatch {
                    expected: scheme,
                    got: w.scheme,
                });
            }
            if w.pubkey.len() != pk_len {
                return Err(DedupError::InvalidPubkeyLen {
                    expected: pk_len,
                    got: w.pubkey.len(),
                });
            }
            if w.signature.len() != sig_len {
                return Err(DedupError::InvalidSigLen {
                    expected: sig_len,
                    got: w.signature.len(),
                });
            }
            let slice = w.pubkey.as_slice();
            if seen.insert(slice, ()).is_none() {
                unique_pks.push(slice);
            }
        }

        if unique_pks.len() > MAX_PUBKEY_TABLE_ENTRIES {
            return Err(DedupError::TableTooLarge {
                count: unique_pks.len(),
                max: MAX_PUBKEY_TABLE_ENTRIES,
            });
        }

        unique_pks.sort_unstable();

        let mut index_map: HashMap<&[u8], u16> = HashMap::with_capacity(unique_pks.len());
        let mut owned_pks = Vec::with_capacity(unique_pks.len());
        for (i, pk) in unique_pks.into_iter().enumerate() {
            index_map.insert(pk, i as u16);
            owned_pks.push(pk.to_vec());
        }

        let mut witnesses = Vec::with_capacity(inline.len());
        for w in inline {
            let idx = *index_map
                .get(w.pubkey.as_slice())
                .expect("pubkey inserted in first pass");
            witnesses.push(IndexedPqWitness {
                scheme,
                bump: w.bump,
                table_index: idx,
                signature: w.signature.clone(),
            });
        }

        let table = PqPubkeyTable {
            scheme,
            pubkeys: owned_pks,
        };
        let witness_root = compute_witness_root(&table, &witnesses);
        Ok(Self {
            table,
            witnesses,
            witness_root,
        })
    }

    /// Serialize to canonical wire bytes:
    /// [witness_root: 32B][table_bytes][witness_count: 4B LE][indexed_witnesses...]
    pub fn to_wire(&self) -> Result<Vec<u8>, DedupError> {
        let cap = 32
            + self.table.wire_len()
            + 4
            + self.witnesses.len() * self.table.scheme.indexed_witness_len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.witness_root);
        self.table.encode_into(&mut out)?;
        out.extend_from_slice(&(self.witnesses.len() as u32).to_le_bytes());
        for w in &self.witnesses {
            out.push(w.scheme as u8);
            out.push(w.bump);
            out.extend_from_slice(&w.table_index.to_le_bytes());
            out.extend_from_slice(&w.signature);
        }
        Ok(out)
    }

    /// Strictly decode wire bytes and verify all security invariants:
    /// - Bounded table size (<= MAX_PUBKEY_TABLE_ENTRIES)
    /// - Canonical lexicographic pubkey order and zero duplicates
    /// - Valid u16 index for every witness
    /// - Zero unreferenced pubkeys in table (prevents pubkey bloat DoS)
    /// - Exact SHA-256 witness_root commitment match
    pub fn decode_and_verify(buf: &[u8]) -> Result<Self, DedupError> {
        if buf.len() < 32 {
            return Err(DedupError::TruncatedWire);
        }
        let mut expected_root = [0u8; 32];
        expected_root.copy_from_slice(&buf[0..32]);

        let (table, table_bytes) = PqPubkeyTable::decode_from(&buf[32..])?;
        let mut cursor = 32 + table_bytes;
        if buf.len() < cursor + 4 {
            return Err(DedupError::TruncatedWire);
        }
        let w_count = u32::from_le_bytes([
            buf[cursor],
            buf[cursor + 1],
            buf[cursor + 2],
            buf[cursor + 3],
        ]) as usize;
        cursor += 4;

        let sig_len = table.scheme.sig_len();
        let w_len = table.scheme.indexed_witness_len();
        let needed = cursor + w_count * w_len;
        if buf.len() < needed {
            return Err(DedupError::TruncatedWire);
        }

        let mut referenced = vec![false; table.pubkeys.len()];
        let mut witnesses = Vec::with_capacity(w_count);
        for _ in 0..w_count {
            let scheme = PqScheme::from_u8(buf[cursor])?;
            if scheme != table.scheme {
                return Err(DedupError::SchemeMismatch {
                    expected: table.scheme,
                    got: scheme,
                });
            }
            let bump = buf[cursor + 1];
            let table_index = u16::from_le_bytes([buf[cursor + 2], buf[cursor + 3]]);
            if (table_index as usize) >= table.pubkeys.len() {
                return Err(DedupError::InvalidIndex {
                    index: table_index,
                    table_len: table.pubkeys.len(),
                });
            }
            referenced[table_index as usize] = true;
            let sig = buf[cursor + 4..cursor + 4 + sig_len].to_vec();
            witnesses.push(IndexedPqWitness {
                scheme,
                bump,
                table_index,
                signature: sig,
            });
            cursor += w_len;
        }

        for (i, used) in referenced.iter().enumerate() {
            if !used {
                return Err(DedupError::UnreferencedPubkey { index: i });
            }
        }

        let actual_root = compute_witness_root(&table, &witnesses);
        if actual_root != expected_root {
            return Err(DedupError::WitnessRootMismatch);
        }

        Ok(Self {
            table,
            witnesses,
            witness_root: expected_root,
        })
    }

    /// Reconstruct inline SIMD-0759 typed witnesses in O(N) via O(1) table lookups.
    pub fn reconstruct_inline(&self) -> Result<Vec<InlinePqWitness>, DedupError> {
        let mut out = Vec::with_capacity(self.witnesses.len());
        for w in &self.witnesses {
            let pk = self.table.get(w.table_index)?;
            out.push(InlinePqWitness {
                scheme: w.scheme,
                bump: w.bump,
                pubkey: pk.to_vec(),
                signature: w.signature.clone(),
            });
        }
        Ok(out)
    }

    /// Wire payload size attributable to witnesses + table (excluding 32B witness_root
    /// which already lives in the SIMD-0781 entry/block header).
    pub fn witness_payload_bytes(&self) -> usize {
        self.table.wire_len()
            + 4
            + self.witnesses.len() * self.table.scheme.indexed_witness_len()
    }
}

fn compute_witness_root(table: &PqPubkeyTable, witnesses: &[IndexedPqWitness]) -> [u8; 32] {
    let table_hash = table.table_hash();
    let mut h = Sha256::new();
    h.update(DOMAIN_WITNESS_BUNDLE);
    h.update(table_hash);
    h.update((witnesses.len() as u32).to_le_bytes());
    for w in witnesses {
        h.update([w.scheme as u8, w.bump]);
        h.update(w.table_index.to_le_bytes());
        h.update(&w.signature);
    }
    h.finalize().into()
}

/// 4-Slot Leader-Turn Rolling Pubkey Cache (800ms window).
/// Within a single leader's 4 consecutive slots, slot 0 emits the initial pubkey table
/// and slots 1..3 emit only newly-seen delta pubkeys appended to the turn cache.
#[derive(Debug, Clone)]
pub struct LeaderTurnPubkeyCache {
    pub scheme: PqScheme,
    pub pubkeys: Vec<Vec<u8>>,
    index_map: HashMap<Vec<u8>, u16>,
}

#[derive(Debug, Clone)]
pub struct LeaderSlotDeltaBundle {
    pub delta_pubkeys: Vec<Vec<u8>>,
    pub witnesses: Vec<IndexedPqWitness>,
}

impl LeaderTurnPubkeyCache {
    pub fn new(scheme: PqScheme) -> Self {
        Self {
            scheme,
            pubkeys: Vec::new(),
            index_map: HashMap::new(),
        }
    }

    pub fn encode_slot(
        &mut self,
        inline: &[InlinePqWitness],
    ) -> Result<LeaderSlotDeltaBundle, DedupError> {
        let mut delta_pubkeys = Vec::new();
        let mut witnesses = Vec::with_capacity(inline.len());
        for w in inline {
            if w.scheme != self.scheme {
                return Err(DedupError::SchemeMismatch {
                    expected: self.scheme,
                    got: w.scheme,
                });
            }
            let idx = if let Some(&existing) = self.index_map.get(&w.pubkey) {
                existing
            } else {
                if self.pubkeys.len() >= MAX_PUBKEY_TABLE_ENTRIES {
                    return Err(DedupError::TableTooLarge {
                        count: self.pubkeys.len() + 1,
                        max: MAX_PUBKEY_TABLE_ENTRIES,
                    });
                }
                let new_idx = self.pubkeys.len() as u16;
                self.pubkeys.push(w.pubkey.clone());
                self.index_map.insert(w.pubkey.clone(), new_idx);
                delta_pubkeys.push(w.pubkey.clone());
                new_idx
            };
            witnesses.push(IndexedPqWitness {
                scheme: w.scheme,
                bump: w.bump,
                table_index: idx,
                signature: w.signature.clone(),
            });
        }
        Ok(LeaderSlotDeltaBundle {
            delta_pubkeys,
            witnesses,
        })
    }

    pub fn apply_and_reconstruct(
        &mut self,
        bundle: &LeaderSlotDeltaBundle,
    ) -> Result<Vec<InlinePqWitness>, DedupError> {
        if self.pubkeys.len() + bundle.delta_pubkeys.len() > MAX_PUBKEY_TABLE_ENTRIES {
            return Err(DedupError::TableTooLarge {
                count: self.pubkeys.len() + bundle.delta_pubkeys.len(),
                max: MAX_PUBKEY_TABLE_ENTRIES,
            });
        }
        for pk in &bundle.delta_pubkeys {
            if pk.len() != self.scheme.pubkey_len() {
                return Err(DedupError::InvalidPubkeyLen {
                    expected: self.scheme.pubkey_len(),
                    got: pk.len(),
                });
            }
            if self.index_map.contains_key(pk) {
                return Err(DedupError::DuplicatePubkey {
                    index: self.pubkeys.len(),
                });
            }
            let idx = self.pubkeys.len() as u16;
            self.pubkeys.push(pk.clone());
            self.index_map.insert(pk.clone(), idx);
        }
        let mut out = Vec::with_capacity(bundle.witnesses.len());
        for w in &bundle.witnesses {
            let pk = self
                .pubkeys
                .get(w.table_index as usize)
                .ok_or(DedupError::InvalidIndex {
                    index: w.table_index,
                    table_len: self.pubkeys.len(),
                })?;
            out.push(InlinePqWitness {
                scheme: w.scheme,
                bump: w.bump,
                pubkey: pk.clone(),
                signature: w.signature.clone(),
            });
        }
        Ok(out)
    }

    pub fn delta_wire_bytes(scheme: PqScheme, bundle: &LeaderSlotDeltaBundle) -> usize {
        3 + bundle.delta_pubkeys.len() * scheme.pubkey_len()
            + 4
            + bundle.witnesses.len() * scheme.indexed_witness_len()
    }
}

/// Deterministic byte expander (SHA-256 counter mode) for generating synthetic PQ keys/sigs
/// uniquely bound to real mainnet signer identities.
pub fn expand_bytes(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut ctr: u32 = 0;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(ctr.to_le_bytes());
        let digest = h.finalize();
        let take = (len - out.len()).min(digest.len());
        out.extend_from_slice(&digest[..take]);
        ctr += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_witness(scheme: PqScheme, signer_id: &str, nonce: u32) -> InlinePqWitness {
        InlinePqWitness {
            scheme,
            bump: 0,
            pubkey: expand_bytes(signer_id.as_bytes(), scheme.pubkey_len()),
            signature: expand_bytes(format!("{signer_id}:{nonce}").as_bytes(), scheme.sig_len()),
        }
    }

    #[test]
    fn round_trip_mldsa44_and_fndsa512() {
        for scheme in [PqScheme::MlDsa44, PqScheme::FnDsa512] {
            let input = vec![
                make_witness(scheme, "signer_b", 1),
                make_witness(scheme, "signer_a", 2),
                make_witness(scheme, "signer_b", 3),
                make_witness(scheme, "signer_c", 4),
                make_witness(scheme, "signer_a", 5),
            ];
            let bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
            assert_eq!(bundle.table.pubkeys.len(), 3);
            let wire = bundle.to_wire().unwrap();
            let decoded = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap();
            assert_eq!(decoded, bundle);
            let reconstructed = decoded.reconstruct_inline().unwrap();
            assert_eq!(reconstructed, input);
        }
    }

    #[test]
    fn rejects_invalid_index() {
        let scheme = PqScheme::FnDsa512;
        let input = vec![make_witness(scheme, "s1", 1)];
        let mut bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
        bundle.witnesses[0].table_index = 99;
        bundle.witness_root = compute_witness_root(&bundle.table, &bundle.witnesses);
        let wire = bundle.to_wire().unwrap();
        let err = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap_err();
        assert_eq!(
            err,
            DedupError::InvalidIndex {
                index: 99,
                table_len: 1
            }
        );
    }

    #[test]
    fn rejects_duplicate_pubkey_in_table() {
        let scheme = PqScheme::MlDsa44;
        let input = vec![make_witness(scheme, "s1", 1)];
        let mut bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
        let dup = bundle.table.pubkeys[0].clone();
        bundle.table.pubkeys.push(dup);
        bundle.witness_root = compute_witness_root(&bundle.table, &bundle.witnesses);
        let wire = bundle.to_wire().unwrap();
        let err = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap_err();
        assert_eq!(err, DedupError::DuplicatePubkey { index: 1 });
    }

    #[test]
    fn rejects_non_canonical_order() {
        let scheme = PqScheme::FnDsa512;
        let input = vec![
            make_witness(scheme, "s1", 1),
            make_witness(scheme, "s2", 2),
        ];
        let mut bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
        bundle.table.pubkeys.swap(0, 1);
        bundle.witness_root = compute_witness_root(&bundle.table, &bundle.witnesses);
        let wire = bundle.to_wire().unwrap();
        let err = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap_err();
        assert_eq!(err, DedupError::NonCanonicalOrder { index: 1 });
    }

    #[test]
    fn rejects_unreferenced_pubkey_bloat_attack() {
        let scheme = PqScheme::MlDsa44;
        let input = vec![make_witness(scheme, "s1", 1)];
        let mut bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
        // Inject a distinct pubkey sorted after s1 that no witness references
        let mut extra = vec![0xFFu8; scheme.pubkey_len()];
        if bundle.table.pubkeys[0] == extra {
            extra[0] = 0xFE;
        }
        bundle.table.pubkeys.push(extra);
        bundle.table.pubkeys.sort();
        // Re-map witness index to s1's new position
        let s1_idx = bundle
            .table
            .pubkeys
            .iter()
            .position(|p| *p == input[0].pubkey)
            .unwrap();
        let unused_idx = 1 - s1_idx;
        bundle.witnesses[0].table_index = s1_idx as u16;
        bundle.witness_root = compute_witness_root(&bundle.table, &bundle.witnesses);
        let wire = bundle.to_wire().unwrap();
        let err = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap_err();
        assert_eq!(err, DedupError::UnreferencedPubkey { index: unused_idx });
    }

    #[test]
    fn rejects_table_too_large() {
        let scheme = PqScheme::FnDsa512;
        let mut buf = vec![0u8; 32 + 3];
        buf[32] = scheme as u8;
        let too_big = (MAX_PUBKEY_TABLE_ENTRIES as u16) + 1;
        buf[33..35].copy_from_slice(&too_big.to_le_bytes());
        let err = DeduplicatedWitnessBundle::decode_and_verify(&buf).unwrap_err();
        assert_eq!(
            err,
            DedupError::TableTooLarge {
                count: MAX_PUBKEY_TABLE_ENTRIES + 1,
                max: MAX_PUBKEY_TABLE_ENTRIES
            }
        );
    }

    #[test]
    fn rejects_witness_root_mismatch() {
        let scheme = PqScheme::FnDsa512;
        let input = vec![make_witness(scheme, "s1", 1)];
        let bundle = DeduplicatedWitnessBundle::encode(scheme, &input).unwrap();
        let mut wire = bundle.to_wire().unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01; // Flip 1 bit in signature
        let err = DeduplicatedWitnessBundle::decode_and_verify(&wire).unwrap_err();
        assert_eq!(err, DedupError::WitnessRootMismatch);
    }

    #[test]
    fn leader_4slot_delta_cache_round_trip() {
        let scheme = PqScheme::FnDsa512;
        let mut enc_cache = LeaderTurnPubkeyCache::new(scheme);
        let mut dec_cache = LeaderTurnPubkeyCache::new(scheme);

        let slot0 = vec![make_witness(scheme, "bot_a", 1), make_witness(scheme, "bot_b", 2)];
        let slot1 = vec![make_witness(scheme, "bot_a", 3), make_witness(scheme, "bot_c", 4)];

        let b0 = enc_cache.encode_slot(&slot0).unwrap();
        assert_eq!(b0.delta_pubkeys.len(), 2);
        let b1 = enc_cache.encode_slot(&slot1).unwrap();
        assert_eq!(b1.delta_pubkeys.len(), 1);

        assert_eq!(dec_cache.apply_and_reconstruct(&b0).unwrap(), slot0);
        assert_eq!(dec_cache.apply_and_reconstruct(&b1).unwrap(), slot1);
    }
}
