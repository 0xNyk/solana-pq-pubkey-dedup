# Mainnet Slot Post-Quantum Pubkey Deduplication Benchmark

**Date:** December 20, 2026  
**Dataset:** 28 contiguous finalized Solana mainnet slots (`483,852,704` to `483,852,731`, 7 consecutive 4-slot leader turns, 5.6 seconds of mainnet at 200ms/slot)  
**RPC Source:** `https://api.mainnet-beta.solana.com` (`maxSupportedTransactionVersion: 1`)  
**Prototype:** Compiled Rust `--release` crate (`src/lib.rs`, `src/main.rs`; 8/8 unit tests passed, zero warnings)

---

## 1. Executive Verdict

**Yes, Slot-Level PQ Pubkey Deduplication is strongly worth proposing as a follow-up optimization to SIMD-0781 (or as a standalone companion SIMD).**

Even on post-Alpenglow Solana mainnet where **on-chain vote transactions are 0** (100% of block traffic is real non-vote user, DeFi, oracle, and MEV/searcher transactions), empirical signer repetition inside a single 200ms slot averages **48.83%** (median **51.08%**, p90 **56.97%**, max **60.57%**). Replacing repeated raw PQ public keys (`1,312 B` for ML-DSA-44 or `897 B` for FN-DSA-512) with 2-byte `u16` indices into a canonical, bounded, SHA-256-committed `PqPubkeyTable`:

- Cuts **FN-DSA-512 (`0x02`)** witness wire bytes by **28.97%** and total live slot wire bytes by **17.98%** at Slot-Level (200ms, zero cross-slot state), reducing modeled Turbine bandwidth at 5,000 TPS (32:32 FEC) from **270.65 Mbps to 222.02 Mbps** (**166.52 Mbps** at 32:16 FEC) and raising the 32,768-shred TPS ceiling by **+21.92%** (**59,485 to 72,525 TPS**).
- Cuts **ML-DSA-44 (`0x01`)** witness wire bytes by **17.78%** and total live slot wire bytes by **14.15%** at Slot-Level, lowering modeled Turbine bandwidth at 5,000 TPS (32:32 FEC) from **503.28 Mbps to 432.06 Mbps** and raising the 32,768-shred TPS ceiling by **+16.49%** (**31,980 to 37,255 TPS**).
- Stacked on top of **FN-DSA-512 + SIMD-0781**, Slot-Level PQ pubkey dedup slashes modeled Turbine bandwidth at 5,000 TPS by **55.89%** vs ML-DSA-44 baseline (**503.28 Mbps -> 222.02 Mbps**) and lifts the 32,768-shred TPS ceiling by **2.27x** (**31,980 -> 72,525 TPS**), with **zero new cryptography** and only **776.16 us/slot** (**0.39%** of a 200ms slot) in Rust `--release` encode + decode + verify + reconstruct CPU overhead.

---

## 2. Real Mainnet Dataset Summary

| Metric | Value |
|---|---|
| Contiguous finalized slots | 28 (`483,852,704` to `483,852,731`) |
| Slot time | 200 ms (5 slots/sec) |
| Total transactions | 8,596 (mean 307.0 txs/slot, observed 1,535.0 TPS) |
| Non-vote transactions | 8,596 (100.0%) |
| Vote transactions | 0 (0.0%; post-Alpenglow Votor consensus votes are off-chain) |
| Transaction versions | v1: 5,070 (59.0%), v0: 2,182 (25.4%), legacy: 1,344 (15.6%) |
| Total required signer slots | 9,040 (mean 1.052 sigs/tx, 322.86 sigs/slot) |
| Unique signers across all 28 slots | 2,266 (74.93% global repetition) |
| Mean base payload bytes/tx (excl. 64B Ed25519 sigs) | 1,006.39 B (base64-sampled across 7 slots, 1,994 txs) |

---

## 3. Empirical Signer Repetition Across Scopes (100% Non-Vote Traffic)

| Scope | Window Duration | Duplicate Pubkeys Eliminated | Notes |
|---|---|---|---|
| Entry-Level (16 txs/entry) | ~10 ms | 16.40% | Fine-grained PoH micro-entry |
| Entry-Level (32 txs/entry) | ~21 ms | 20.86% | Medium PoH entry |
| Entry-Level (64 txs/entry) | ~42 ms | 27.52% | Standard 64-tx PoH entry |
| **Slot-Level (1 slot)** | **200 ms** | **48.83% mean (51.08% p50)** | **p10: 36.57%, p90: 56.97%, max: 60.57%** |
| **Leader Turn (4 slots)** | **800 ms** | **63.36%** | **7 full 4-slot leader turns** |
| Rolling 10-slot window | 2.0 s | 69.51% | 19 sliding windows |
| Rolling 16-slot window | 3.2 s | 72.40% | 13 sliding windows |
| Rolling 20-slot window | 4.0 s | 73.33% | 9 sliding windows |
| Full 28-slot window | 5.6 s | 74.93% | 2,266 unique signers / 9,040 sig slots |

**Signer concentration per 200ms slot:**
- **Top-10 signers per slot:** mean **28.93%** of all signatures (p50 **28.71%**, max **35.26%**)
- **Top-50 signers per slot:** mean **65.95%** of all signatures (p50 **65.50%**, max **81.03%**)

---

## 4. Compiled Rust `--release` Benchmark Results

Constants match Agave v5.0 / SIMD-0781: 200ms slots (5 slots/sec), 963 B data shred payload, 1,228 B UDP wire shred packet, `DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768` (31,555,584 B/slot), base payload = 1,006.39 B/tx, 1.052 sigs/tx.

### 4.1 ML-DSA-44 (`0x01`: 1,312 B pubkey, 2,420 B sig, 3,734 B inline witness)

| Scope | Witness B/tx | Total B/tx | Witness Sav | Total Wire Sav | Obs. Data Shreds/slot | Obs. Turbine 32:32 / 32:16 (Mbps) | 5,000 TPS Data Shreds | 5,000 TPS Turbine 32:32 / 32:16 (Mbps) | Max TPS @ 32k Shreds | Codec CPU (us/slot) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline (no dedup) | 3,926.87 | 4,933.26 | 0.00% | 0.00% | 1,573 | 154.53 / 115.90 | 5,123 | 503.28 / 377.46 | 31,980 | 0.0 |
| Entry-Level (64 tx) | 3,549.35 | 4,555.74 | 9.61% | 7.65% | 1,453 | 142.74 / 107.06 | 4,731 | 464.77 / 348.58 | 34,630 (+8.29%) | 2,088.0 (1.04%) |
| **Slot-Level (200ms)** | **3,228.58** | **4,234.97** | **17.78%** | **14.15%** | **1,351** | **132.72 / 99.54** | **4,398** | **432.06 / 324.04** | **37,255 (+16.49%)** | **2,018.4 (1.01%)** |
| 4-Slot Leader (800ms) | 3,054.73 | 4,061.12 | 22.21% | 17.68% | 1,295 | 127.22 / 95.42 | 4,218 | 414.38 / 310.78 | 38,850 (+21.48%) | 625.4 (0.31%) |

### 4.2 FN-DSA-512 (`0x02`: 897 B pubkey, 666 B padded sig, 1,565 B inline witness)

| Scope | Witness B/tx | Total B/tx | Witness Sav | Total Wire Sav | Obs. Data Shreds/slot | Obs. Turbine 32:32 / 32:16 (Mbps) | 5,000 TPS Data Shreds | 5,000 TPS Turbine 32:32 / 32:16 (Mbps) | Max TPS @ 32k Shreds | Codec CPU (us/slot) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline (no dedup) | 1,645.84 | 2,652.23 | 0.00% | 0.00% | 846 | 83.11 / 62.33 | 2,755 | 270.65 / 202.99 | 59,485 | 0.0 |
| Entry-Level (64 tx) | 1,388.43 | 2,394.82 | 15.64% | 9.71% | 764 | 75.06 / 56.29 | 2,487 | 244.32 / 183.24 | 65,880 (+10.75%) | 902.7 (0.45%) |
| **Slot-Level (200ms)** | **1,169.10** | **2,175.49** | **28.97%** | **17.98%** | **694** | **68.18 / 51.13** | **2,260** | **222.02 / 166.52** | **72,525 (+21.92%)** | **776.2 (0.39%)** |
| 4-Slot Leader (800ms) | 1,050.24 | 2,056.63 | 36.19% | 22.46% | 656 | 64.45 / 48.33 | 2,136 | 209.84 / 157.38 | 76,715 (+28.97%) | 374.4 (0.19%) |

### 4.3 Rust `--release` CPU Latency Breakdown (per 200ms slot)

| Scheme & Scope | Encode (us/slot) | Decode + Verify (us/slot) | Reconstruct Inline (us/slot) | Total (us/slot) | % of 200ms Slot |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 Entry-64 | 1,219.64 | 799.72 | 68.64 | 2,088.00 | 1.04% |
| ML-DSA-44 Slot | 1,184.52 | 744.41 | 89.48 | 2,018.41 | 1.01% |
| ML-DSA-44 4-Slot Leader | 333.01 | 292.40 | (included) | 625.41 | 0.31% |
| FN-DSA-512 Entry-64 | 546.23 | 318.90 | 37.57 | 902.70 | 0.45% |
| FN-DSA-512 Slot | 471.28 | 267.08 | 37.80 | 776.16 | 0.39% |
| FN-DSA-512 4-Slot Leader | 203.15 | 171.21 | (included) | 374.36 | 0.19% |

*(Note: 4-Slot Leader numbers are lower per slot because the prototype measures incremental delta-table append + O(1) lookup without re-sorting/re-hashing the full table on every slot.)*

---

## 5. Wire Format, Security Invariants, and Architectural Recommendation

### Wire Format & DoS Guards (Verified by 8/8 Unit Tests)
- **Canonical `PqPubkeyTable`:** `[scheme: 1B][count: 2B u16 LE][pk_0][pk_1]...[pk_{count-1}]`, lexicographically sorted, strictly unique, bounded at `MAX_PUBKEY_TABLE_ENTRIES = 4,096`.
- **Indexed Witness:** `[scheme: 1B][bump: 1B][table_idx: 2B u16 LE][sig]` (saves `1,310 B` per repeated ML-DSA-44 signer and `895 B` per repeated FN-DSA-512 signer).
- **Deterministic Merkle Commitment:** `witness_root = SHA-256(DOMAIN_WITNESS_BUNDLE || SHA-256(DOMAIN_PUBKEY_TABLE || table) || witness_count || indexed_witnesses)`, bound directly into the SIMD-0781 `EntryWitnessBundle` header.
- **Unit tests (`cargo test --release`, 8/8 passed):**
  1. `round_trip_mldsa44_and_fndsa512`
  2. `rejects_invalid_index`
  3. `rejects_duplicate_pubkey_in_table`
  4. `rejects_non_canonical_order`
  5. `rejects_unreferenced_pubkey_bloat_attack`
  6. `rejects_table_too_large`
  7. `rejects_witness_root_mismatch`
  8. `leader_4slot_delta_cache_round_trip`

### Architectural Recommendation: Slot-Scoped Streaming Append-Only Table
- **Why Slot-Level beats 4-Slot Leader-Turn as the SIMD target:** Slot-Level captures **78% to 80%** of the 4-slot leader-turn savings (**17.98% vs 22.46%** total wire reduction on FN-DSA-512) while requiring **zero cross-slot state** and zero fork-choice/skip-slot cache invalidation complexity.
- **Why Slot-Scoped Streaming beats Entry-Level (64 tx):** To avoid buffering an entire 200ms slot before Turbine shredding, a leader can emit pubkey table deltas **append-only in first-appearance order** as PoH entries stream out during the slot. Every subsequent transaction in that 200ms slot references the 2-byte `u16` index of any pubkey already streamed earlier in the same slot. That delivers **both** zero slot-buffering latency for Turbine and the full **48.83% pubkey deduplication / 17.98% total wire reduction** of Slot-Level dedup.

---

## 6. Artifacts

- `data/mainnet_slots.json` (28 contiguous mainnet slots, 8,596 txs)
- `results.json` (complete structured benchmark output)
- `pq_pubkey_dedup_benchmark.png` (2x2 dark-theme benchmark chart)
- `src/` (compiled Rust `--release` crate + 8 unit tests)
