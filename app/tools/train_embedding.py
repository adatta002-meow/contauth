#!/usr/bin/env python3
"""Train the Stage-3 behavioural embedding model (1D-CNN + Bi-GRU) and export it to ONNX.

Inputs are *real* window vectors exported by the daemon on the owner's own machine:

    sudo cadenced export-training-data owner.csv          # macOS / Linux
    cadenced.exe export-training-data owner.csv            # elevated prompt on Windows

Optionally add exports from other people who *consented* to help (each file = one
subject). With ≥2 subjects the model is trained with supervised contrastive loss,
which separates people far better; with the owner alone it falls back to a
self-supervised (SimCLR-style) objective that learns invariances of the owner's
own behaviour.

    python tools/train_embedding.py --owner owner.csv --others alice.csv bob.csv \
        --out embedding.onnx

Install the result where the service looks for it and restart the service:

    macOS:   /Library/Application Support/CadenceGuard/models/embedding.onnx
    Windows: C:\\ProgramData\\CadenceGuard\\models\\embedding.onnx

The exported graph contains the feature standardisation, so the daemon feeds raw
56-dimensional vectors: input  "windows"   float32[1, T, 56]
                       output "embedding" float32[1, 64]  (L2-normalised)
"""
from __future__ import annotations

import argparse
import csv
import math
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

FEATURE_DIM = 56
# Context / mask features carry no identity; they are zeroed after standardisation
# (indices must match cadence-core::ml::features::idx).
NON_IDENTITY = [53, 54, 55]


def load_export(path: Path) -> list[np.ndarray]:
    """Return contiguous runs (gap ≤ 60 s) of window vectors from a daemon CSV export."""
    rows: list[tuple[int, np.ndarray]] = []
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        cols = [f"f{i}" for i in range(FEATURE_DIM)]
        missing = [c for c in cols if c not in (reader.fieldnames or [])]
        if missing:
            sys.exit(f"{path}: not a cadenced export (missing {missing[:3]}…)")
        for r in reader:
            rows.append((int(r["ts_ms"]), np.array([float(r[c]) for c in cols], dtype=np.float32)))
    rows.sort(key=lambda x: x[0])
    runs: list[list[np.ndarray]] = []
    last = None
    for ts, v in rows:
        if last is None or ts - last > 60_000:
            runs.append([])
        runs[-1].append(v)
        last = ts
    return [np.stack(r) for r in runs if len(r) > 0]


def sequences(runs: list[np.ndarray], t: int, stride: int) -> np.ndarray:
    out = []
    for r in runs:
        if len(r) < t:
            pad = np.repeat(r[:1], t - len(r), axis=0)
            out.append(np.concatenate([pad, r]))
            continue
        for s in range(0, len(r) - t + 1, stride):
            out.append(r[s : s + t])
    return np.stack(out).astype(np.float32) if out else np.zeros((0, t, FEATURE_DIM), np.float32)


class BehaviourEmbedder(nn.Module):
    """Standardise → 2×Conv1d over time → Bi-GRU → mean-pool → linear → L2-normalise."""

    def __init__(self, mean: np.ndarray, std: np.ndarray, emb_dim: int = 64):
        super().__init__()
        self.register_buffer("mean", torch.tensor(mean, dtype=torch.float32))
        self.register_buffer("inv_std", torch.tensor(1.0 / np.maximum(std, 1e-3), dtype=torch.float32))
        mask = torch.ones(FEATURE_DIM)
        mask[NON_IDENTITY] = 0.0
        self.register_buffer("mask", mask)
        self.conv = nn.Sequential(
            nn.Conv1d(FEATURE_DIM, 64, kernel_size=3, padding=1),
            nn.GELU(),
            nn.Conv1d(64, 64, kernel_size=3, padding=1),
            nn.GELU(),
        )
        self.gru = nn.GRU(64, 48, batch_first=True, bidirectional=True)
        self.head = nn.Linear(96, emb_dim)

    def forward(self, windows: torch.Tensor) -> torch.Tensor:  # [B, T, F]
        windows = torch.where(torch.isnan(windows), self.mean.expand_as(windows), windows)  # unknown → owner mean
        x = ((windows - self.mean) * self.inv_std).clamp(-8.0, 8.0) * self.mask
        x = self.conv(x.transpose(1, 2)).transpose(1, 2)  # [B, T, 64]
        h, _ = self.gru(x)  # [B, T, 96]
        z = self.head(h.mean(dim=1))
        return F.normalize(z, dim=-1)


def augment(x: torch.Tensor, std: torch.Tensor) -> torch.Tensor:
    """Behaviour-preserving perturbations in raw feature space (NaN stays NaN → mean in the model)."""
    noise = torch.randn_like(x) * 0.15 * std
    keep = (torch.rand(x.shape[0], x.shape[1], 1) > 0.15).float()  # time masking
    fdrop = (torch.rand(x.shape[0], 1, x.shape[2]) > 0.1).float()  # feature dropout
    return (x + noise) * keep * fdrop + (1 - keep * fdrop) * torch.nanmean(x, dim=1, keepdim=True)


def nt_xent(z1: torch.Tensor, z2: torch.Tensor, tau: float) -> torch.Tensor:
    z = torch.cat([z1, z2])
    sim = z @ z.T / tau
    n = z1.shape[0]
    sim.fill_diagonal_(-1e9)
    targets = torch.cat([torch.arange(n, 2 * n), torch.arange(0, n)])
    return F.cross_entropy(sim, targets)


def supcon(z: torch.Tensor, labels: torch.Tensor, tau: float) -> torch.Tensor:
    sim = z @ z.T / tau
    eye = torch.eye(len(z), dtype=torch.bool)
    sim = sim.masked_fill(eye, -1e9)
    pos = (labels[:, None] == labels[None, :]) & ~eye
    log_prob = sim - torch.logsumexp(sim, dim=1, keepdim=True)
    n_pos = pos.sum(1).clamp(min=1)
    return -((log_prob * pos).sum(1) / n_pos).mean()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--owner", type=Path, required=True, help="owner export from `cadenced export-training-data`")
    ap.add_argument("--others", type=Path, nargs="*", default=[], help="exports from consenting other people (one file per person)")
    ap.add_argument("--out", type=Path, default=Path("embedding.onnx"))
    ap.add_argument("--seq-len", type=int, default=12, help="windows per sequence (T); 12 × 5 s = 1 minute")
    ap.add_argument("--epochs", type=int, default=40)
    ap.add_argument("--batch", type=int, default=128)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--tau", type=float, default=0.1)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    t = args.seq_len

    subjects = [load_export(args.owner)] + [load_export(p) for p in args.others]
    seqs = [sequences(runs, t, stride=2) for runs in subjects]
    counts = [len(s) for s in seqs]
    if counts[0] < 64:
        sys.exit(f"owner export has only {counts[0]} sequences; collect more data (Stage 2+) before training")
    print(f"sequences per subject: {counts}")

    all_windows = np.concatenate([s.reshape(-1, FEATURE_DIM) for s in seqs])
    mean = np.nan_to_num(np.nanmean(all_windows, 0))
    std = np.nan_to_num(np.nanstd(all_windows, 0), nan=1.0)
    std = np.maximum(std, 0.01 + 0.05 * np.abs(mean))

    x = torch.tensor(np.concatenate(seqs))  # may contain NaN = unknown feature
    y = torch.tensor(np.concatenate([np.full(len(s), i) for i, s in enumerate(seqs)]))
    std_t = torch.tensor(np.maximum(std, 1e-3))

    # Hold out the most recent 15 % of each subject for validation.
    idx_train, idx_val = [], []
    off = 0
    for c in counts:
        cut = off + int(c * 0.85)
        idx_train += list(range(off, cut))
        idx_val += list(range(cut, off + c))
        off += c
    idx_train_t = torch.tensor(idx_train)

    model = BehaviourEmbedder(mean, std)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.epochs)
    multi = len(seqs) >= 2
    print(f"objective: {'supervised contrastive' if multi else 'self-supervised NT-Xent (owner only)'}")

    for epoch in range(args.epochs):
        model.train()
        perm = idx_train_t[torch.randperm(len(idx_train_t))]
        total = 0.0
        steps = 0
        for b in range(0, len(perm), args.batch):
            bi = perm[b : b + args.batch]
            if len(bi) < 4:
                continue
            xb = x[bi]
            if multi:
                z = model(torch.cat([augment(xb, std_t), augment(xb, std_t)]))
                loss = supcon(z, torch.cat([y[bi], y[bi]]), args.tau)
            else:
                loss = nt_xent(model(augment(xb, std_t)), model(augment(xb, std_t)), args.tau)
            opt.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            total += loss.item()
            steps += 1
        sched.step()
        if epoch % 5 == 0 or epoch == args.epochs - 1:
            print(f"epoch {epoch:3d}  loss {total / max(steps, 1):.4f}")

    # Validation: cosine of held-out windows to the owner centroid.
    model.eval()
    with torch.no_grad():
        owner_train = model(x[[i for i in idx_train if y[i] == 0]])
        centroid = F.normalize(owner_train.mean(0), dim=0)
        val = torch.tensor(idx_val)
        zv = model(x[val])
        cos = zv @ centroid
        yv = y[val]
        own = cos[yv == 0]
        print(f"held-out owner cosine: p5={own.quantile(0.05):.3f} median={own.median():.3f}")
        if multi and (yv != 0).any():
            oth = cos[yv != 0]
            # Equal error rate on held-out data.
            thr = torch.linspace(-1, 1, 401)
            frr = torch.stack([(own < th).float().mean() for th in thr])
            far = torch.stack([(oth >= th).float().mean() for th in thr])
            k = int(torch.argmin((frr - far).abs()))
            print(f"held-out others cosine median={oth.median():.3f}; EER≈{(frr[k] + far[k]) / 2 * 100:.1f}% at cos {thr[k]:.2f}")

    dummy = torch.zeros(1, t, FEATURE_DIM)
    torch.onnx.export(
        model,
        (dummy,),
        str(args.out),
        input_names=["windows"],
        output_names=["embedding"],
        opset_version=17,
        dynamo=False,
    )
    print(f"wrote {args.out}")

    try:
        import onnxruntime as ort

        so = ort.SessionOptions()
        so.intra_op_num_threads = 1
        sess = ort.InferenceSession(str(args.out), so, providers=["CPUExecutionProvider"])
        sample = x[:1].numpy()
        ref = model(x[:1]).detach().numpy()
        out = sess.run(None, {"windows": sample})[0]
        t0 = time.perf_counter()
        for _ in range(200):
            sess.run(None, {"windows": sample})
        ms = (time.perf_counter() - t0) / 200 * 1000
        print(f"onnxruntime check: max |Δ| vs PyTorch = {np.abs(out - ref).max():.2e}; latency {ms:.2f} ms/inference (1 thread)")
        if not math.isfinite(ms) or ms > 5.0:
            print("warning: inference above the 5 ms budget on this machine", file=sys.stderr)
    except ImportError:
        print("onnxruntime not installed; skipped verification")


if __name__ == "__main__":
    main()
