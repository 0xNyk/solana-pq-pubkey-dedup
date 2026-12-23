# solana-pq-pubkey-dedup

Compiled Rust codec, verifier, and real mainnet benchmark for **Slot-Scoped Post-Quantum Public Key Deduplication** on Solana TxV2 (**SIMD-0759**) and Witness Separation (**SIMD-0781**).

Even on post-Alpenglow Solana mainnet with **0 on-chain vote transactions** (100% non-vote user, DeFi, oracle, and MEV/searcher traffic), empirical signer repetition inside a single **200ms slot (5 slots/sec)** averages **48.83%** (median **51.08%**, p90 **56.97%**, max **60.57%**) across 28 contiguous finalized mainnet slots (`483,852,704..=483,852,731`, 8,596 transactions, 9,040 required signer slots).

Replacing repeated raw PQ public keys (`1,312 B` for ML-DSA-44 or `897 B` for FN-DSA-512) with 2-byte `u16` indices into a canonical, bounded, SHA-256-committed `PqPubkeyTable` cuts live Turbine wire traffic and lifts the 32,768-shred TPS ceiling with **zero new cryptography** and **zero cross-slot state**.

![Mainnet Slot PQ Pubkey Deduplication Benchmark](pq_pubkey_dedup_benchmark.png)

## Key Mainnet Results (28 Contiguous Finalized Slots, 200ms Slots)

Constants match Agave v5.0 / SIMD-0781: 200ms slots (5 slots/sec), 963 B data shred payload, 1,228 B UDP wire shred packet, `DEFAULT_MAX_DATA_SHREDS_PER_SLOT = 32,768` (31,555,584 B/slot), measured mean base payload `1,006.39 B/tx`, `1.052 sigs/tx`.

### FN-DSA-512 (`0x02`: 897 B pubkey, 666 B padded sig, 1,565 B inline witness)

| Scope | Witness B/tx | Total B/tx | Witness Sav | Total Wire Sav | 5,000 TPS Data Shreds | 5,000 TPS Turbine 32:32 / 32:16 | Max TPS @ 32k Shreds |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline (no dedup) | 1,645.84 | 2,652.23 | 0.00% | 0.00% | 2,755 | 270.65 / 202.99 Mbps | 59,485 |
| Entry-Level (64 tx) | 1,388.43 | 2,394.82 | 15.64% | 9.71% | 2,487 | 244.32 / 183.24 Mbps | 65,880 (+10.75%) |
| **Slot-Level (200ms)** | **1,169.10** | **2,175.49** | **28.97%** | **17.98%** | **2,260** | **222.02 / 166.52 Mbps** | **72,525 (+21.92%)** |
| 4-Slot Leader (800ms) | 1,050.24 | 2,056.63 | 36.19% | 22.46% | 2,136 | 209.84 / 157.38 Mbps | 76,715 (+28.97%) |

### ML-DSA-44 (`0x01`: 1,312 B pubkey, 2,420 B sig, 3,734 B inline witness)

| Scope | Witness B/tx | Total B/tx | Witness Sav | Total Wire Sav | 5,000 TPS Data Shreds | 5,000 TPS Turbine 32:32 / 32:16 | Max TPS @ 32k Shreds |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline (no dedup) | 3,926.87 | 4,933.26 | 0.00% | 0.00% | 5,123 | 503.28 / 377.46 Mbps | 31,980 |
| Entry-Level (64 tx) | 3,549.35 | 4,555.74 | 9.61% | 7.65% | 4,731 | 464.77 / 348.58 Mbps | 34,630 (+8.29%) |
| **Slot-Level (200ms)** | **3,228.58** | **4,234.97** | **17.78%** | **14.15%** | **4,398** | **432.06 / 324.04 Mbps** | **37,255 (+16.49%)** |
| 4-Slot Leader (800ms) | 3,054.73 | 4,061.12 | 22.21% | 17.68% | 4,218 | 414.38 / 310.78 Mbps | 38,850 (+21.48%) |

Stacked on top of **FN-DSA-512 + SIMD-0781**, Slot-Level PQ pubkey dedup cuts modeled Turbine bandwidth at 5,000 TPS (32:32 FEC) by **55.89%** vs ML-DSA-44 baseline (**503.28 Mbps -> 222.02 Mbps**) and lifts the 32,768-shred TPS ceiling by **2.27x** (**31,980 -> 72,525 TPS**), with **< 0.4%** of a 200ms slot spent on Rust `--release` encode + decode + verify + reconstruct CPU work (~776 us/slot for FN-DSA-512).

## Architecture

```text
                    SIMD-0781 Entry / Slot Witness Plane
  +----------------------------------------------------------------------+
  |  Inline TxV2 Witnesses: [scheme:1B | bump:1B | pubkey:897/1312B | sig]
  +-----------------------------------+----------------------------------+
                                      |
                       Slot-Scoped Deduplication
                                      v
  +-----------------------------------+----------------------------------+
  |  PqPubkeyTable (bounded <= 4,096 entries, strictly unique)           |
  |    [scheme:1B | count:u16 LE | pk_0 | pk_1 | ... | pk_{count-1}]     |
  +-----------------------------------+----------------------------------+
                                      |
                  2-byte u16 LE index | (saves 895 B FN-DSA / 1,310 B ML-DSA)
                                      v
  +-----------------------------------+----------------------------------+
  |  IndexedPqWitness: [scheme:1B | bump:1B | table_idx:u16 LE | sig]    |
  +-----------------------------------+----------------------------------+
                                      |
                       Domain-Separated SHA-256 Root
                                      v
  witness_root = SHA256(DOMAIN_WITNESS_BUNDLE
                     || SHA256(DOMAIN_PUBKEY_TABLE || table)
                     || witness_count || indexed_witnesses)
```

### Security & DoS Invariants (8/8 Unit Tests)

- **Hard table cap:** `MAX_PUBKEY_TABLE_ENTRIES = 4,096` (strictly bounded below `u16::MAX`).
- **No duplicate or unreferenced pubkeys:** Decoder rejects duplicate keys, out-of-range `u16` indices, non-canonical ordering, and unreferenced pubkey bloat attacks.
- **Zero cross-slot state:** Table resets at every 200ms slot boundary, eliminating fork-choice and skip-slot cache invalidation complexity.
- **Deterministic commitment:** `witness_root` binds both the pubkey table and every indexed witness into the SIMD-0781 `EntryWitnessBundle` header.

## Quick Start

### 1. Run Unit Tests and Mainnet Benchmark (Offline, Uses Included 28-Slot Dataset)

```bash
# Run all 8 codec, verifier, and DoS-guard unit tests
cargo test --release

# Re-run the full 28-slot mainnet benchmark against data/mainnet_slots.json -> results.json
cargo run --release
```

You can also pass custom input/output paths:

```bash
cargo run --release -- data/mainnet_slots.json results.json
```

### 2. Fetch Fresh Contiguous Mainnet Slots (Optional, Requires Python 3.10+)

```bash
# Uses https://api.mainnet-beta.solana.com by default, or set SOLANA_RPC_URL
python3 scripts/fetch_mainnet_slots.py
cargo run --release
```

### 3. Regenerate the 2x2 Benchmark Chart (Requires matplotlib + numpy)

```bash
python3 scripts/make_chart.py
```

## Repository Layout

- `src/lib.rs` - Canonical `PqPubkeyTable`, `IndexedPqWitness`, `DeduplicatedWitnessBundle`, `LeaderTurnPubkeyCache`, SHA-256 commitment verifier, and 8 unit tests.
- `src/main.rs` - Compiled `--release` benchmark runner across Entry-Level (64 tx), Slot-Level (200ms), and 4-Slot Leader-Turn (800ms) scopes.
- `data/mainnet_slots.json` - 28 contiguous finalized Solana mainnet slots (`483,852,704..=483,852,731`, 8,596 txs, 0 vote txs).
- `results.json` - Structured benchmark output.
- `report.md` - Full benchmark report and architectural recommendation.
- `scripts/fetch_mainnet_slots.py` - Reproducible mainnet slot fetcher (no API keys required).
- `scripts/make_chart.py` - 2x2 dark-theme benchmark chart generator.

## Related Specifications & Repositories

- **SIMD-0781 (PQ Witness Separation & Byte-Weighted Fees):** https://github.com/solana-foundation/solana-improvement-documents/pull/781
- **SIMD-0782 (Q-Day Cutover & Two-Stage Account Recovery):** https://github.com/solana-foundation/solana-improvement-documents/pull/782
- **Post-Quantum Solana Benchmarks:** https://github.com/0xNyk/solana-pq-benchmarks
- **Q-Day Cutover & Recovery Simulator:** https://github.com/0xNyk/solana-qday-simulator

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
