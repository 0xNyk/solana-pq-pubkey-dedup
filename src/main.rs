//! Mainnet Slot PQ Pubkey Deduplication Benchmark Runner (Compiled Rust --release).
//!
//! Reads real finalized Solana mainnet blocks from data/mainnet_slots.json (or CLI arg 1),
//! benchmarks canonical Entry-Level (64 tx/entry), Slot-Level (200ms), and 4-Slot Leader-Turn (800ms)
//! PQ pubkey table deduplication for ML-DSA-44 (0x01) and FN-DSA-512 (0x02), and writes results.json.

use pq_pubkey_dedup::{
    expand_bytes, DeduplicatedWitnessBundle, InlinePqWitness, LeaderTurnPubkeyCache, PqScheme,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::Instant;

const DEFAULT_INPUT_PATH: &str = "data/mainnet_slots.json";
const DEFAULT_OUTPUT_PATH: &str = "results.json";

// Solana mainnet Alpenglow / Agave v5.0 constants (200ms slots = 5 slots/sec)
const SLOT_MS: u64 = 200;
const SLOTS_PER_SEC: f64 = 1000.0 / (SLOT_MS as f64); // 5.0
const DATA_SHRED_PAYLOAD_B: usize = 963;
const MAX_DATA_SHREDS_PER_SLOT: usize = 32_768;
const MAX_SLOT_PAYLOAD_B: usize = MAX_DATA_SHREDS_PER_SLOT * DATA_SHRED_PAYLOAD_B; // 31,555,584 B
const UDP_SHRED_PACKET_B: usize = 1228;
const BENCH_ITERS: usize = 50;

#[derive(Deserialize)]
struct RawDataset {
    fetched_at_utc: String,
    rpc: String,
    slot_range: [u64; 2],
    slot_count: usize,
    contiguous: bool,
    tx_versions: HashMap<String, usize>,
    sampled_wire_stats: SampledWireStats,
    slots: Vec<RawSlot>,
}

#[derive(Deserialize, Serialize, Clone)]
struct SampledWireStats {
    sample_tx_count: usize,
    mean_non_vote_base_payload_bytes: f64,
    mean_vote_base_payload_bytes: f64,
    mean_all_base_payload_bytes: f64,
}

#[derive(Deserialize)]
struct RawSlot {
    slot: u64,
    #[allow(dead_code)]
    block_time: Option<i64>,
    tx_count: usize,
    vote_tx_count: usize,
    non_vote_tx_count: usize,
    txs: Vec<RawTx>,
}

#[derive(Deserialize)]
struct RawTx {
    #[allow(dead_code)]
    v: String,
    vote: bool,
    signers: Vec<String>,
    #[allow(dead_code)]
    wire_b: Option<usize>,
}

#[derive(Serialize)]
struct DatasetSummary {
    fetched_at_utc: String,
    rpc: String,
    slot_ms: u64,
    slots_per_sec: f64,
    slot_range: [u64; 2],
    slot_count: usize,
    contiguous: bool,
    total_txs: usize,
    non_vote_txs: usize,
    vote_txs: usize,
    total_signer_slots: usize,
    mean_txs_per_slot: f64,
    observed_tps: f64,
    mean_sigs_per_tx: f64,
    mean_sigs_per_slot: f64,
    unique_signers_global: usize,
    global_dedup_rate_pct: f64,
    tx_versions: HashMap<String, usize>,
    sampled_wire_stats: SampledWireStats,
}

#[derive(Serialize)]
struct RepetitionStats {
    per_slot_p10_pct: f64,
    per_slot_p50_pct: f64,
    per_slot_mean_pct: f64,
    per_slot_p90_pct: f64,
    per_slot_max_pct: f64,
    entry_16_dedup_pct: f64,
    entry_32_dedup_pct: f64,
    entry_64_dedup_pct: f64,
    window_4slot_dedup_pct: f64,
    window_10slot_dedup_pct: f64,
    window_16slot_dedup_pct: f64,
    window_20slot_dedup_pct: f64,
    window_28slot_dedup_pct: f64,
    top10_signer_share_mean_pct: f64,
    top10_signer_share_p50_pct: f64,
    top50_signer_share_mean_pct: f64,
    top50_signer_share_p50_pct: f64,
    per_slot_breakdown: Vec<SlotRepetitionRow>,
}

#[derive(Serialize)]
struct SlotRepetitionRow {
    slot: u64,
    tx_count: usize,
    signer_slots: usize,
    unique_signers: usize,
    dedup_rate_pct: f64,
    top10_share_pct: f64,
}

#[derive(Serialize)]
struct TpsScalePoint {
    tps: usize,
    txs_per_slot: f64,
    total_slot_bytes: f64,
    data_shreds_per_slot: usize,
    total_shreds_fec_32_32: usize,
    total_shreds_fec_32_16: usize,
    turbine_mbps_fec_32_32: f64,
    turbine_mbps_fec_32_16: f64,
    exceeds_32k_shred_cap: bool,
}

#[derive(Serialize)]
struct ScopeBenchmark {
    scope: String,
    scheme: String,
    total_witness_bytes_28slots: usize,
    mean_witness_bytes_per_slot: f64,
    mean_witness_bytes_per_tx: f64,
    mean_total_bytes_per_slot: f64,
    mean_total_bytes_per_tx: f64,
    witness_savings_vs_baseline_pct: f64,
    total_wire_savings_vs_baseline_pct: f64,
    observed_data_shreds_per_slot: usize,
    observed_turbine_mbps_32_32: f64,
    observed_turbine_mbps_32_16: f64,
    max_txs_per_slot_at_32k_shreds: usize,
    max_tps_ceiling_at_32k_shreds: usize,
    tps_ceiling_gain_vs_baseline_pct: f64,
    encode_us_per_slot: f64,
    decode_verify_us_per_slot: f64,
    reconstruct_us_per_slot: f64,
    total_codec_us_per_slot: f64,
    codec_pct_of_200ms_slot: f64,
    tps_scaling: Vec<TpsScalePoint>,
}

#[derive(Serialize)]
struct FullReport {
    dataset: DatasetSummary,
    repetition: RepetitionStats,
    benchmarks: Vec<ScopeBenchmark>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let k = ((sorted.len() - 1) as f64) * (p / 100.0);
    let f = k.floor() as usize;
    let c = (f + 1).min(sorted.len() - 1);
    sorted[f] + (sorted[c] - sorted[f]) * (k - (f as f64))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn compute_turbine_mbps(data_shreds: usize, fec_mult: f64) -> f64 {
    let total_shreds = (data_shreds as f64) * fec_mult;
    let bits_per_sec = total_shreds * (UDP_SHRED_PACKET_B as f64) * 8.0 * SLOTS_PER_SEC;
    round2(bits_per_sec / 1_000_000.0)
}

fn build_tps_scaling(mean_total_bytes_per_tx: f64) -> Vec<TpsScalePoint> {
    let mut out = Vec::new();
    for &tps in &[1500usize, 3000, 5000] {
        let txs_per_slot = (tps as f64) / SLOTS_PER_SEC;
        let total_slot_bytes = txs_per_slot * mean_total_bytes_per_tx;
        let data_shreds = (total_slot_bytes / (DATA_SHRED_PAYLOAD_B as f64)).ceil() as usize;
        let total_32_32 = data_shreds * 2;
        let total_32_16 = ((data_shreds as f64) * 1.5).ceil() as usize;
        out.push(TpsScalePoint {
            tps,
            txs_per_slot: round2(txs_per_slot),
            total_slot_bytes: round2(total_slot_bytes),
            data_shreds_per_slot: data_shreds,
            total_shreds_fec_32_32: total_32_32,
            total_shreds_fec_32_16: total_32_16,
            turbine_mbps_fec_32_32: compute_turbine_mbps(data_shreds, 2.0),
            turbine_mbps_fec_32_16: compute_turbine_mbps(data_shreds, 1.5),
            exceeds_32k_shred_cap: data_shreds > MAX_DATA_SHREDS_PER_SLOT,
        });
    }
    out
}

fn entry_dedup_rate(slots: &[RawSlot], entry_size: usize) -> f64 {
    let mut total_sigs = 0usize;
    let mut total_unique = 0usize;
    for s in slots {
        for chunk in s.txs.chunks(entry_size) {
            let mut set: HashSet<&str> = HashSet::new();
            for tx in chunk {
                for pk in &tx.signers {
                    total_sigs += 1;
                    set.insert(pk.as_str());
                }
            }
            total_unique += set.len();
        }
    }
    round2((1.0 - (total_unique as f64) / (total_sigs as f64)) * 100.0)
}

fn window_dedup_rate(slots: &[RawSlot], window: usize, step: usize) -> f64 {
    let mut total_sigs = 0usize;
    let mut total_unique = 0usize;
    let mut i = 0usize;
    while i + window <= slots.len() {
        let mut set: HashSet<&str> = HashSet::new();
        for s in &slots[i..i + window] {
            for tx in &s.txs {
                for pk in &tx.signers {
                    total_sigs += 1;
                    set.insert(pk.as_str());
                }
            }
        }
        total_unique += set.len();
        i += step;
    }
    round2((1.0 - (total_unique as f64) / (total_sigs as f64)) * 100.0)
}

fn benchmark_scheme(
    scheme: PqScheme,
    slots: &[RawSlot],
    mean_base_payload_b: f64,
    total_txs: usize,
) -> Vec<ScopeBenchmark> {
    let n_slots = slots.len();

    // Deterministically map every unique real mainnet base58 pubkey to a fixed synthetic PQ pubkey
    let mut pk_cache: HashMap<&str, Vec<u8>> = HashMap::new();
    for s in slots {
        for tx in &s.txs {
            for signer in &tx.signers {
                pk_cache
                    .entry(signer.as_str())
                    .or_insert_with(|| expand_bytes(signer.as_bytes(), scheme.pubkey_len()));
            }
        }
    }
    let dummy_sig = vec![0xA5u8; scheme.sig_len()];

    // Pre-build inline witnesses per slot and per 64-tx entry
    let slot_witnesses: Vec<Vec<InlinePqWitness>> = slots
        .iter()
        .map(|s| {
            let mut v = Vec::new();
            for tx in &s.txs {
                for signer in &tx.signers {
                    v.push(InlinePqWitness {
                        scheme,
                        bump: 0,
                        pubkey: pk_cache[signer.as_str()].clone(),
                        signature: dummy_sig.clone(),
                    });
                }
            }
            v
        })
        .collect();

    let entry64_witnesses: Vec<Vec<Vec<InlinePqWitness>>> = slots
        .iter()
        .map(|s| {
            s.txs
                .chunks(64)
                .map(|chunk| {
                    let mut v = Vec::new();
                    for tx in chunk {
                        for signer in &tx.signers {
                            v.push(InlinePqWitness {
                                scheme,
                                bump: 0,
                                pubkey: pk_cache[signer.as_str()].clone(),
                                signature: dummy_sig.clone(),
                            });
                        }
                    }
                    v
                })
                .collect()
        })
        .collect();

    let total_sigs: usize = slot_witnesses.iter().map(|v| v.len()).sum();
    let baseline_witness_28 = total_sigs * scheme.inline_witness_len();
    let mean_txs_per_slot = (total_txs as f64) / (n_slots as f64);
    let baseline_total_per_tx =
        mean_base_payload_b + (baseline_witness_28 as f64) / (total_txs as f64);
    let baseline_max_tps =
        ((MAX_SLOT_PAYLOAD_B as f64) / baseline_total_per_tx).floor() as usize * (SLOTS_PER_SEC as usize);

    let make_row = |scope: &str,
                    witness_28: usize,
                    enc_us: f64,
                    dec_us: f64,
                    rec_us: f64|
     -> ScopeBenchmark {
        let mean_w_slot = (witness_28 as f64) / (n_slots as f64);
        let mean_w_tx = (witness_28 as f64) / (total_txs as f64);
        let mean_tot_tx = mean_base_payload_b + mean_w_tx;
        let mean_tot_slot = mean_txs_per_slot * mean_tot_tx;
        let w_sav = (1.0 - (witness_28 as f64) / (baseline_witness_28 as f64)) * 100.0;
        let tot_sav = (1.0 - mean_tot_tx / baseline_total_per_tx) * 100.0;
        let obs_shreds = (mean_tot_slot / (DATA_SHRED_PAYLOAD_B as f64)).ceil() as usize;
        let max_txs_slot = ((MAX_SLOT_PAYLOAD_B as f64) / mean_tot_tx).floor() as usize;
        let max_tps = max_txs_slot * (SLOTS_PER_SEC as usize);
        let tps_gain = ((max_tps as f64) / (baseline_max_tps as f64) - 1.0) * 100.0;
        let tot_codec = enc_us + dec_us + rec_us;
        ScopeBenchmark {
            scope: scope.to_string(),
            scheme: scheme.name().to_string(),
            total_witness_bytes_28slots: witness_28,
            mean_witness_bytes_per_slot: round2(mean_w_slot),
            mean_witness_bytes_per_tx: round2(mean_w_tx),
            mean_total_bytes_per_slot: round2(mean_tot_slot),
            mean_total_bytes_per_tx: round2(mean_tot_tx),
            witness_savings_vs_baseline_pct: round2(w_sav),
            total_wire_savings_vs_baseline_pct: round2(tot_sav),
            observed_data_shreds_per_slot: obs_shreds,
            observed_turbine_mbps_32_32: compute_turbine_mbps(obs_shreds, 2.0),
            observed_turbine_mbps_32_16: compute_turbine_mbps(obs_shreds, 1.5),
            max_txs_per_slot_at_32k_shreds: max_txs_slot,
            max_tps_ceiling_at_32k_shreds: max_tps,
            tps_ceiling_gain_vs_baseline_pct: round2(tps_gain),
            encode_us_per_slot: round2(enc_us),
            decode_verify_us_per_slot: round2(dec_us),
            reconstruct_us_per_slot: round2(rec_us),
            total_codec_us_per_slot: round2(tot_codec),
            codec_pct_of_200ms_slot: round2((tot_codec / 200_000.0) * 100.0),
            tps_scaling: build_tps_scaling(mean_tot_tx),
        }
    };

    // 1. Baseline (no pubkey dedup)
    let row_baseline = make_row("baseline", baseline_witness_28, 0.0, 0.0, 0.0);

    // 2. Entry-level (64 txs/entry)
    let mut entry64_bytes_28 = 0usize;
    let mut entry64_wires: Vec<Vec<u8>> = Vec::new();
    for slot_entries in &entry64_witnesses {
        for entry in slot_entries {
            let b = DeduplicatedWitnessBundle::encode(scheme, entry).unwrap();
            entry64_bytes_28 += b.witness_payload_bytes();
            entry64_wires.push(b.to_wire().unwrap());
        }
    }
    let t0 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for slot_entries in &entry64_witnesses {
            for entry in slot_entries {
                let b = DeduplicatedWitnessBundle::encode(scheme, entry).unwrap();
                std::hint::black_box(b.to_wire().unwrap());
            }
        }
    }
    let enc_e64_us = t0.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);

    let mut decoded_e64 = Vec::with_capacity(entry64_wires.len());
    let t1 = Instant::now();
    for iter in 0..BENCH_ITERS {
        for w in &entry64_wires {
            let d = DeduplicatedWitnessBundle::decode_and_verify(w).unwrap();
            if iter == 0 {
                decoded_e64.push(d);
            } else {
                std::hint::black_box(d);
            }
        }
    }
    let dec_e64_us = t1.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);

    let t2 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for d in &decoded_e64 {
            std::hint::black_box(d.reconstruct_inline().unwrap());
        }
    }
    let rec_e64_us = t2.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);
    let row_entry64 = make_row("entry_64", entry64_bytes_28, enc_e64_us, dec_e64_us, rec_e64_us);

    // 3. Slot-level (1 slot = 200ms)
    let mut slot_bytes_28 = 0usize;
    let mut slot_wires: Vec<Vec<u8>> = Vec::with_capacity(n_slots);
    for sw in &slot_witnesses {
        let b = DeduplicatedWitnessBundle::encode(scheme, sw).unwrap();
        slot_bytes_28 += b.witness_payload_bytes();
        slot_wires.push(b.to_wire().unwrap());
    }
    let t0 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for sw in &slot_witnesses {
            let b = DeduplicatedWitnessBundle::encode(scheme, sw).unwrap();
            std::hint::black_box(b.to_wire().unwrap());
        }
    }
    let enc_slot_us = t0.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);

    let mut decoded_slots = Vec::with_capacity(n_slots);
    let t1 = Instant::now();
    for iter in 0..BENCH_ITERS {
        for w in &slot_wires {
            let d = DeduplicatedWitnessBundle::decode_and_verify(w).unwrap();
            if iter == 0 {
                decoded_slots.push(d);
            } else {
                std::hint::black_box(d);
            }
        }
    }
    let dec_slot_us = t1.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);

    let t2 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for d in &decoded_slots {
            std::hint::black_box(d.reconstruct_inline().unwrap());
        }
    }
    let rec_slot_us = t2.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);
    let row_slot = make_row("slot", slot_bytes_28, enc_slot_us, dec_slot_us, rec_slot_us);

    // 4. 4-Slot Leader-Turn Rolling Cache (800ms = 4 consecutive slots per leader)
    let mut l4_bytes_28 = 0usize;
    let mut l4_bundles = Vec::with_capacity(n_slots);
    for turn in slot_witnesses.chunks(4) {
        let mut cache = LeaderTurnPubkeyCache::new(scheme);
        for sw in turn {
            let b = cache.encode_slot(sw).unwrap();
            l4_bytes_28 += LeaderTurnPubkeyCache::delta_wire_bytes(scheme, &b);
            l4_bundles.push(b);
        }
    }
    let t0 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for turn in slot_witnesses.chunks(4) {
            let mut cache = LeaderTurnPubkeyCache::new(scheme);
            for sw in turn {
                std::hint::black_box(cache.encode_slot(sw).unwrap());
            }
        }
    }
    let enc_l4_us = t0.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);

    let t1 = Instant::now();
    for _ in 0..BENCH_ITERS {
        for turn in l4_bundles.chunks(4) {
            let mut cache = LeaderTurnPubkeyCache::new(scheme);
            for b in turn {
                std::hint::black_box(cache.apply_and_reconstruct(b).unwrap());
            }
        }
    }
    let dec_rec_l4_us = t1.elapsed().as_secs_f64() * 1e6 / ((BENCH_ITERS * n_slots) as f64);
    let row_l4 = make_row("leader_4slot", l4_bytes_28, enc_l4_us, dec_rec_l4_us, 0.0);

    vec![row_baseline, row_entry64, row_slot, row_l4]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input_path = args.get(1).map(String::as_str).unwrap_or(DEFAULT_INPUT_PATH);
    let output_path = args.get(2).map(String::as_str).unwrap_or(DEFAULT_OUTPUT_PATH);
    let raw_text = fs::read_to_string(input_path).expect("failed to read mainnet_slots.json");
    let ds: RawDataset = serde_json::from_str(&raw_text).expect("failed to parse mainnet_slots.json");

    let n_slots = ds.slots.len();
    let total_txs: usize = ds.slots.iter().map(|s| s.tx_count).sum();
    let vote_txs: usize = ds.slots.iter().map(|s| s.vote_tx_count).sum();
    let non_vote_txs: usize = ds.slots.iter().map(|s| s.non_vote_tx_count).sum();

    let mut global_signers: HashSet<&str> = HashSet::new();
    let mut total_signer_slots = 0usize;
    let mut per_slot_rates: Vec<f64> = Vec::with_capacity(n_slots);
    let mut top10_shares: Vec<f64> = Vec::with_capacity(n_slots);
    let mut top50_shares: Vec<f64> = Vec::with_capacity(n_slots);
    let mut per_slot_rows: Vec<SlotRepetitionRow> = Vec::with_capacity(n_slots);

    for s in &ds.slots {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        let mut sigs = 0usize;
        for tx in &s.txs {
            let _ = tx.vote;
            for pk in &tx.signers {
                sigs += 1;
                total_signer_slots += 1;
                global_signers.insert(pk.as_str());
                *counts.entry(pk.as_str()).or_insert(0) += 1;
            }
        }
        let u = counts.len();
        let rate = if sigs > 0 {
            (1.0 - (u as f64) / (sigs as f64)) * 100.0
        } else {
            0.0
        };
        per_slot_rates.push(rate);

        let mut freqs: Vec<usize> = counts.values().copied().collect();
        freqs.sort_unstable_by(|a, b| b.cmp(a));
        let top10: usize = freqs.iter().take(10).sum();
        let top50: usize = freqs.iter().take(50).sum();
        let t10 = (top10 as f64) / (sigs as f64) * 100.0;
        let t50 = (top50 as f64) / (sigs as f64) * 100.0;
        top10_shares.push(t10);
        top50_shares.push(t50);

        per_slot_rows.push(SlotRepetitionRow {
            slot: s.slot,
            tx_count: s.tx_count,
            signer_slots: sigs,
            unique_signers: u,
            dedup_rate_pct: round2(rate),
            top10_share_pct: round2(t10),
        });
    }

    let mut sorted_rates = per_slot_rates.clone();
    sorted_rates.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut sorted_t10 = top10_shares.clone();
    sorted_t10.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut sorted_t50 = top50_shares.clone();
    sorted_t50.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let mean_rate = per_slot_rates.iter().sum::<f64>() / (n_slots as f64);
    let mean_t10 = top10_shares.iter().sum::<f64>() / (n_slots as f64);
    let mean_t50 = top50_shares.iter().sum::<f64>() / (n_slots as f64);

    let mean_txs_per_slot = (total_txs as f64) / (n_slots as f64);
    let observed_tps = mean_txs_per_slot * SLOTS_PER_SEC;
    let mean_base_b = ds.sampled_wire_stats.mean_all_base_payload_bytes;

    let dataset_summary = DatasetSummary {
        fetched_at_utc: ds.fetched_at_utc,
        rpc: ds.rpc,
        slot_ms: SLOT_MS,
        slots_per_sec: SLOTS_PER_SEC,
        slot_range: ds.slot_range,
        slot_count: ds.slot_count,
        contiguous: ds.contiguous,
        total_txs,
        non_vote_txs,
        vote_txs,
        total_signer_slots,
        mean_txs_per_slot: round2(mean_txs_per_slot),
        observed_tps: round2(observed_tps),
        mean_sigs_per_tx: round2((total_signer_slots as f64) / (total_txs as f64)),
        mean_sigs_per_slot: round2((total_signer_slots as f64) / (n_slots as f64)),
        unique_signers_global: global_signers.len(),
        global_dedup_rate_pct: round2(
            (1.0 - (global_signers.len() as f64) / (total_signer_slots as f64)) * 100.0,
        ),
        tx_versions: ds.tx_versions,
        sampled_wire_stats: ds.sampled_wire_stats,
    };

    let repetition = RepetitionStats {
        per_slot_p10_pct: round2(percentile(&sorted_rates, 10.0)),
        per_slot_p50_pct: round2(percentile(&sorted_rates, 50.0)),
        per_slot_mean_pct: round2(mean_rate),
        per_slot_p90_pct: round2(percentile(&sorted_rates, 90.0)),
        per_slot_max_pct: round2(*sorted_rates.last().unwrap_or(&0.0)),
        entry_16_dedup_pct: entry_dedup_rate(&ds.slots, 16),
        entry_32_dedup_pct: entry_dedup_rate(&ds.slots, 32),
        entry_64_dedup_pct: entry_dedup_rate(&ds.slots, 64),
        window_4slot_dedup_pct: window_dedup_rate(&ds.slots, 4, 4),
        window_10slot_dedup_pct: window_dedup_rate(&ds.slots, 10, 1),
        window_16slot_dedup_pct: window_dedup_rate(&ds.slots, 16, 1),
        window_20slot_dedup_pct: window_dedup_rate(&ds.slots, 20, 1),
        window_28slot_dedup_pct: window_dedup_rate(&ds.slots, 28, 28),
        top10_signer_share_mean_pct: round2(mean_t10),
        top10_signer_share_p50_pct: round2(percentile(&sorted_t10, 50.0)),
        top50_signer_share_mean_pct: round2(mean_t50),
        top50_signer_share_p50_pct: round2(percentile(&sorted_t50, 50.0)),
        per_slot_breakdown: per_slot_rows,
    };

    let mut benchmarks = Vec::new();
    benchmarks.extend(benchmark_scheme(PqScheme::MlDsa44, &ds.slots, mean_base_b, total_txs));
    benchmarks.extend(benchmark_scheme(PqScheme::FnDsa512, &ds.slots, mean_base_b, total_txs));

    // Print concise summary table to stdout
    println!("=== PQ PUBKEY DEDUP BENCHMARK ({} mainnet slots, {} txs, 200ms slots) ===", n_slots, total_txs);
    println!("{:<10} {:<13} {:>9} {:>9} {:>9} {:>8} {:>10} {:>10} {:>10}",
        "Scheme", "Scope", "Wit/tx B", "Tot/tx B", "TotSav%", "Shreds", "Mbps32:32", "MaxTPS32k", "Codec us");
    for b in &benchmarks {
        println!("{:<10} {:<13} {:>9.1} {:>9.1} {:>8.2}% {:>8} {:>10.2} {:>10} {:>10.1}",
            b.scheme, b.scope, b.mean_witness_bytes_per_tx, b.mean_total_bytes_per_tx,
            b.total_wire_savings_vs_baseline_pct, b.observed_data_shreds_per_slot,
            b.observed_turbine_mbps_32_32, b.max_tps_ceiling_at_32k_shreds, b.total_codec_us_per_slot);
    }

    let report = FullReport {
        dataset: dataset_summary,
        repetition,
        benchmarks,
    };
    let json = serde_json::to_string_pretty(&report).expect("serialize report");
    fs::write(output_path, json).expect("write results.json");
    println!("\nWrote {}", output_path);
}
