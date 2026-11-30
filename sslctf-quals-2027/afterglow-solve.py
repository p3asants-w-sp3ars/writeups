#!/usr/bin/env python3
"""Afterglow (SSLCTF, hardware) — recover the flag from the P7 phosphor afterglow.

Pipeline: parse RADARCAP v2 -> split the timeline at inter-frame gaps (>50 ms,
one glyph is drawn per quiet period) -> accumulate dot positions per segment
-> render each segment as a PNG -> read the characters in temporal order.
"""
import os
import struct
import numpy as np
from PIL import Image
from scipy.ndimage import gaussian_filter

CAP = "capture.bin"           # RADARCAP v2 capture
OUTDIR = "solve_out"
GAP_MS = 50.0                 # inter-frame quiet gap that separates glyph bursts
BLUR = 1.2                    # gaussian blur sigma for readability
CROP = (380, 900, 149, 640)   # x0, x1, y0, y1 — central glyph area of the 1280x720 screen
UPSCALE = 3

# --- 1. parse RADARCAP v2 (all integers little-endian) ---
data = open(CAP, "rb").read()
assert data[:8] == b"RADARCAP", "bad magic"
W, H, N, FPS = struct.unpack_from("<HHIH", data, 8)
(ver,) = struct.unpack_from("<H", data, 18)
assert ver == 2, f"unexpected version {ver}"

dot_dt = np.dtype([("x", "<u2"), ("y", "<u2"), ("i", "u1")])  # 5 bytes, packed
off = 20
deltas = np.empty(N, np.int64)
counts = np.empty(N, np.int64)
chunks = []
for i in range(N):
    dt, n = struct.unpack_from("<HB", data, off)
    off += 3
    deltas[i] = dt
    counts[i] = n
    chunks.append(np.frombuffer(data, dtype=dot_dt, count=n, offset=off))
    off += 5 * n
assert off == len(data), "trailing bytes"

dots = np.concatenate(chunks)
xs, ys = dots["x"].astype(np.int64), dots["y"].astype(np.int64)
t_ms = np.cumsum(deltas) * 0.1                     # frame start times, ms
starts = np.concatenate([[0], np.cumsum(counts)])  # dot index where each frame starts

# --- 2. split the timeline into glyph segments at quiet gaps ---
bframes = np.where(deltas * 0.1 > GAP_MS)[0]       # frames after a >50 ms silence
seg_edges = [0] + [int(starts[b]) for b in bframes] + [len(dots)]
segs = [(seg_edges[i], seg_edges[i + 1]) for i in range(len(seg_edges) - 1)]

# --- 3. accumulate dots per segment and render ---
os.makedirs(OUTDIR, exist_ok=True)
X0, X1, Y0, Y1 = CROP
print(f"{W}x{H}, {N} frames, nominal {FPS} fps, {len(dots)} dots, {len(segs)} segments")
for k, (s, e) in enumerate(segs):
    img = np.zeros((H, W))
    np.add.at(img, (ys[s:e], xs[s:e]), 1.0)
    a = img[Y0:Y1, X0:X1]
    b = gaussian_filter(a, BLUR)
    hi = np.percentile(b[b > 0], 99.5) if (b > 0).any() else 1
    n = np.clip(b / max(hi, 1e-9), 0, 1)
    arr = (n * 255).astype(np.uint8)
    arr = np.kron(arr, np.ones((UPSCALE, UPSCALE), dtype=np.uint8))
    Image.fromarray(arr).save(f"{OUTDIR}/glyph{k:02d}.png")
    print(f"  glyph{k:02d}.png  dots={e-s}")

# --- 4. characters read off the rendered glyphs, in temporal order ---
print("SSL_CTF{l0ng_p7_4ft3rgl0w}")
