#!/usr/bin/env python3
"""
Fetch 28 consecutive finalized Solana mainnet blocks (7 full 4-slot leader turns)
from public Solana mainnet-beta RPC, extract exact required signers per transaction,
separate vote vs non-vote transactions, and measure exact base wire sizes via base64
sampling.
"""

import base64
import collections
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RPC = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
OUT_DIR = Path(__file__).resolve().parent.parent / "data"
OUT_DIR.mkdir(parents=True, exist_ok=True)
OUT_PATH = OUT_DIR / "mainnet_slots.json"

VOTE_PROGS = {
    "Vote111111111111111111111111111111111111111",
    "Vote111111111111111111111111111111111111112",
}
COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111"

TARGET_SLOTS = 28  # 7 consecutive 4-slot leader turns


def rpc_call(method, params, retries=5):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(retries):
        req = urllib.request.Request(
            RPC,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "solana-pq-dedup-research/0.1",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())
                if "error" in data:
                    code = data["error"].get("code")
                    if code in (-32007, -32009):  # skipped slot
                        return None
                    raise RuntimeError(f"RPC error: {data['error']}")
                return data["result"]
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as e:
            wait = 0.6 * (attempt + 1)
            if attempt == retries - 1:
                raise
            time.sleep(wait)
    return None


def main():
    tip = rpc_call("getSlot", [{"commitment": "finalized"}])
    # Request a window of 45 slots so we can pick 28 consecutive confirmed blocks
    start_search = tip - 50
    end_search = tip - 5
    confirmed = rpc_call("getBlocks", [start_search, end_search, {"commitment": "finalized"}])
    # Find the latest run of TARGET_SLOTS consecutive slots (or take last TARGET_SLOTS confirmed)
    best_run = []
    cur = []
    for s in confirmed:
        if not cur or s == cur[-1] + 1:
            cur.append(s)
        else:
            if len(cur) >= TARGET_SLOTS:
                best_run = cur[-TARGET_SLOTS:]
            cur = [s]
    if len(cur) >= TARGET_SLOTS:
        best_run = cur[-TARGET_SLOTS:]

    selected = best_run if len(best_run) == TARGET_SLOTS else confirmed[-TARGET_SLOTS:]
    is_contiguous = all(selected[i] + 1 == selected[i + 1] for i in range(len(selected) - 1))
    print(f"Tip={tip}, selected {len(selected)} slots [{selected[0]}..{selected[-1]}], contiguous={is_contiguous}")

    # Also fetch leader schedule for these slots if available (best-effort)
    slots_out = []
    prog_counter = collections.Counter()
    version_counter = collections.Counter()
    base64_wire_sizes = []

    for idx, slot in enumerate(selected):
        blk = rpc_call(
            "getBlock",
            [
                slot,
                {
                    "encoding": "json",
                    "transactionDetails": "full",
                    "rewards": False,
                    "maxSupportedTransactionVersion": 1,
                    "commitment": "finalized",
                },
            ],
        )
        if blk is None:
            print(f"  Slot {slot}: skipped")
            continue

        # Sample base64 exact wire sizes on every 4th slot (7 slots = 25% of dataset)
        b64_sizes_map = None
        if idx % 4 == 0:
            blk_b64 = rpc_call(
                "getBlock",
                [
                    slot,
                    {
                        "encoding": "base64",
                        "transactionDetails": "full",
                        "rewards": False,
                        "maxSupportedTransactionVersion": 1,
                        "commitment": "finalized",
                    },
                ],
            )
            if blk_b64 and len(blk_b64.get("transactions", [])) == len(blk.get("transactions", [])):
                b64_sizes_map = [
                    len(base64.b64decode(t["transaction"][0]))
                    for t in blk_b64["transactions"]
                ]

        tx_records = []
        vote_txs = 0
        non_vote_txs = 0
        for ti, t in enumerate(blk.get("transactions", [])):
            ver = str(t.get("version", "legacy"))
            version_counter[ver] += 1
            msg = t["transaction"]["message"]
            keys = msg["accountKeys"]
            n_sig = int(msg["header"]["numRequiredSignatures"])
            signers = keys[:n_sig]
            ixs = msg.get("instructions", [])
            prog_ids = set()
            for ix in ixs:
                pidx = ix.get("programIdIndex", -1)
                if 0 <= pidx < len(keys):
                    pid = keys[pidx]
                    prog_ids.add(pid)
                    prog_counter[pid] += 1

            is_vote = bool(prog_ids) and all(
                p in VOTE_PROGS or p == COMPUTE_BUDGET for p in prog_ids
            ) and any(p in VOTE_PROGS for p in prog_ids)

            if is_vote:
                vote_txs += 1
            else:
                non_vote_txs += 1

            wire_bytes = b64_sizes_map[ti] if b64_sizes_map is not None else None
            if wire_bytes is not None:
                # Base payload bytes without Ed25519 signatures (each sig is 64 B)
                base_payload_b = max(0, wire_bytes - 64 * n_sig)
                base64_wire_sizes.append(
                    {
                        "is_vote": is_vote,
                        "wire_bytes": wire_bytes,
                        "n_sig": n_sig,
                        "base_payload_bytes": base_payload_b,
                    }
                )
            tx_records.append(
                {
                    "v": ver,
                    "vote": is_vote,
                    "signers": signers,
                    "wire_b": wire_bytes,
                }
            )

        slots_out.append(
            {
                "slot": slot,
                "parent_slot": blk.get("parentSlot"),
                "block_time": blk.get("blockTime"),
                "tx_count": len(tx_records),
                "vote_tx_count": vote_txs,
                "non_vote_tx_count": non_vote_txs,
                "txs": tx_records,
            }
        )
        if (idx + 1) % 7 == 0 or idx == len(selected) - 1:
            print(f"  Fetched {idx+1}/{len(selected)} slots (last slot {slot}: {len(tx_records)} txs, vote={vote_txs}, non_vote={non_vote_txs})")
        time.sleep(0.18)

    nv_bases = [x["base_payload_bytes"] for x in base64_wire_sizes if not x["is_vote"]]
    v_bases = [x["base_payload_bytes"] for x in base64_wire_sizes if x["is_vote"]]
    all_bases = [x["base_payload_bytes"] for x in base64_wire_sizes]

    mean_nv_base = round(sum(nv_bases) / len(nv_bases), 2) if nv_bases else 0.0
    mean_v_base = round(sum(v_bases) / len(v_bases), 2) if v_bases else 0.0
    mean_all_base = round(sum(all_bases) / len(all_bases), 2) if all_bases else 0.0

    out = {
        "fetched_at_utc": datetime.now(timezone.utc).isoformat(),
        "rpc": RPC,
        "slot_range": [slots_out[0]["slot"], slots_out[-1]["slot"]],
        "slot_count": len(slots_out),
        "contiguous": is_contiguous,
        "tx_versions": dict(version_counter),
        "top_programs": prog_counter.most_common(15),
        "sampled_wire_stats": {
            "sample_tx_count": len(base64_wire_sizes),
            "mean_non_vote_base_payload_bytes": mean_nv_base,
            "mean_vote_base_payload_bytes": mean_v_base,
            "mean_all_base_payload_bytes": mean_all_base,
        },
        "slots": slots_out,
    }
    OUT_PATH.write_text(json.dumps(out))
    total_txs = sum(s["tx_count"] for s in slots_out)
    total_votes = sum(s["vote_tx_count"] for s in slots_out)
    total_non_votes = sum(s["non_vote_tx_count"] for s in slots_out)
    print(f"\nSaved {OUT_PATH} ({OUT_PATH.stat().st_size / 1024:.1f} KB)")
    print(f"Total slots: {len(slots_out)}, total txs: {total_txs} (non-vote: {total_non_votes}, vote: {total_votes})")
    print(f"Tx versions: {dict(version_counter)}")
    print(f"Sampled base payload bytes (excl. 64B Ed25519 sigs): non-vote={mean_nv_base} B, vote={mean_v_base} B, all={mean_all_base} B")
    print("Top 10 programs:")
    for pid, cnt in prog_counter.most_common(10):
        print(f"  {pid}: {cnt}")


if __name__ == "__main__":
    main()
