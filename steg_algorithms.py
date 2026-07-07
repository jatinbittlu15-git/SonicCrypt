"""
Steganography Algorithms & Analysis Module
===========================================
Provides multiple encoding algorithms, steganalysis, and anti-forensics.
"""

import wave
import hashlib
import random
import struct
import math
import os

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM 1: LSB CLASSIC (1-bit)  — already exists, included for registry
# ──────────────────────────────────────────────────────────────────────────────

def lsb_capacity(wav_path):
    try:
        with wave.open(wav_path, "rb") as aw:
            n = aw.getnframes() * aw.getnchannels() * aw.getsampwidth()
        return max(0, (n - 32) // 8)
    except Exception:
        return 0

def lsb_encode(audio_path, output_path, secret, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    capacity = (len(frames) - 32) // 8
    if len(secret) > capacity:
        raise ValueError(f"Message too long: {len(secret)} chars, capacity {capacity}.")
    msg_len = len(secret)
    for i in range(32):
        bit = (msg_len >> (31 - i)) & 0x01
        frames[i] = (frames[i] & 0xFE) | bit
    for i, ch in enumerate(secret):
        byte = ord(ch)
        for j in range(8):
            idx = 32 + i * 8 + j
            frames[idx] = (frames[idx] & 0xFE) | ((byte >> (7 - j)) & 0x01)
    out_aw = wave.open(output_path, mode="wb")
    out_aw.setparams(params)
    out_aw.writeframes(bytes(frames))
    out_aw.close()

def lsb_decode(audio_path, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    if len(frames) < 32:
        raise ValueError("Audio file too short.")
    msg_len = 0
    for i in range(32):
        msg_len = (msg_len << 1) | (frames[i] & 0x01)
    max_cap = (len(frames) - 32) // 8
    if msg_len <= 0 or msg_len > max_cap:
        raise ValueError(f"No valid hidden message found (len={msg_len}, cap={max_cap}).")
    chars = []
    for i in range(msg_len):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | (frames[32 + i * 8 + j] & 0x01)
        chars.append(chr(byte) if byte < 128 else '?')
    return "".join(chars)

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM 2: LSB ENHANCED (2-bit)
# ──────────────────────────────────────────────────────────────────────────────

def lsb2_capacity(wav_path):
    try:
        with wave.open(wav_path, "rb") as aw:
            n = aw.getnframes() * aw.getnchannels() * aw.getsampwidth()
        return max(0, (n - 16) // 4)
    except Exception:
        return 0

def lsb2_encode(audio_path, output_path, secret, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    capacity = (len(frames) - 16) // 4
    if len(secret) > capacity:
        raise ValueError(f"Message too long: {len(secret)} chars, capacity {capacity}.")
    msg_len = len(secret)
    for i in range(16):
        bits = (msg_len >> (30 - i * 2)) & 0x03
        frames[i] = (frames[i] & 0xFC) | bits
    for i, ch in enumerate(secret):
        byte = ord(ch)
        for j in range(4):
            idx = 16 + i * 4 + j
            bits = (byte >> (6 - j * 2)) & 0x03
            frames[idx] = (frames[idx] & 0xFC) | bits
    out_aw = wave.open(output_path, mode="wb")
    out_aw.setparams(params)
    out_aw.writeframes(bytes(frames))
    out_aw.close()

def lsb2_decode(audio_path, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    if len(frames) < 16:
        raise ValueError("Audio file too short.")
    msg_len = 0
    for i in range(16):
        msg_len = (msg_len << 2) | (frames[i] & 0x03)
    max_cap = (len(frames) - 16) // 4
    if msg_len <= 0 or msg_len > max_cap:
        raise ValueError(f"No valid hidden message found.")
    chars = []
    for i in range(msg_len):
        byte = 0
        for j in range(4):
            byte = (byte << 2) | (frames[16 + i * 4 + j] & 0x03)
        chars.append(chr(byte) if byte < 128 else '?')
    return "".join(chars)

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM 3: SPREAD SPECTRUM
# ──────────────────────────────────────────────────────────────────────────────

def spread_capacity(wav_path):
    return lsb_capacity(wav_path)

def spread_encode(audio_path, output_path, secret, fernet_key=None):
    if fernet_key is None:
        raise ValueError("Spread Spectrum requires the Fernet key.")
    aw = wave.open(audio_path, mode="rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    seed = int(hashlib.md5(fernet_key).hexdigest()[:8], 16)
    rng = random.Random(seed)
    total = len(frames)
    indices = list(range(total))
    rng.shuffle(indices)
    bits_needed = 32 + len(secret) * 8
    if bits_needed > total:
        raise ValueError("Message too long for this audio file.")
    selected = indices[:bits_needed]
    msg_len = len(secret)
    for i in range(32):
        bit = (msg_len >> (31 - i)) & 0x01
        frames[selected[i]] = (frames[selected[i]] & 0xFE) | bit
    for i, ch in enumerate(secret):
        byte = ord(ch)
        for j in range(8):
            bi = 32 + i * 8 + j
            frames[selected[bi]] = (frames[selected[bi]] & 0xFE) | ((byte >> (7 - j)) & 0x01)
    out_aw = wave.open(output_path, mode="wb")
    out_aw.setparams(params)
    out_aw.writeframes(bytes(frames))
    out_aw.close()

def spread_decode(audio_path, fernet_key=None):
    if fernet_key is None:
        raise ValueError("Spread Spectrum requires the Fernet key.")
    aw = wave.open(audio_path, mode="rb")
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    seed = int(hashlib.md5(fernet_key).hexdigest()[:8], 16)
    rng = random.Random(seed)
    total = len(frames)
    indices = list(range(total))
    rng.shuffle(indices)
    msg_len = 0
    for i in range(32):
        msg_len = (msg_len << 1) | (frames[indices[i]] & 0x01)
    max_cap = (total - 32) // 8
    if msg_len <= 0 or msg_len > max_cap:
        raise ValueError("No valid hidden message found.")
    chars = []
    for i in range(msg_len):
        byte = 0
        for j in range(8):
            bi = 32 + i * 8 + j
            byte = (byte << 1) | (frames[indices[bi]] & 0x01)
        chars.append(chr(byte) if byte < 128 else '?')
    return "".join(chars)

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM 4: AI-ADAPTIVE (noise-aware embedding)
# ──────────────────────────────────────────────────────────────────────────────

BLOCK_SIZE = 32

def ai_capacity(wav_path):
    try:
        with wave.open(wav_path, "rb") as aw:
            n = aw.getnframes() * aw.getnchannels() * aw.getsampwidth()
        n_blocks = n // BLOCK_SIZE
        return max(0, (n_blocks - 1) // 8)
    except Exception:
        return 0

def _block_variances(frames, block_size=BLOCK_SIZE):
    n = len(frames)
    n_blocks = n // block_size
    variances = []
    for b in range(1, n_blocks):
        start = b * block_size + 1
        end = b * block_size + block_size
        block = frames[start:end]
        if len(block) == 0:
            continue
        mean = sum(block) / len(block)
        var = sum((x - mean) ** 2 for x in block) / len(block)
        variances.append((var, b))
    variances.sort(key=lambda x: -x[0])
    return variances

def ai_encode(audio_path, output_path, secret, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    msg_len = len(secret)
    for i in range(32):
        bit = (msg_len >> (31 - i)) & 0x01
        frames[i] = (frames[i] & 0xFE) | bit
    bv = _block_variances(frames)
    data_bits = msg_len * 8
    if data_bits > len(bv):
        raise ValueError(f"Message too long for AI-Adaptive (need {data_bits} blocks, have {len(bv)}).")
    for bit_i in range(data_bits):
        ch_idx = bit_i // 8
        bit_pos = bit_i % 8
        byte = ord(secret[ch_idx])
        bit = (byte >> (7 - bit_pos)) & 0x01
        _, blk = bv[bit_i]
        fi = blk * BLOCK_SIZE
        frames[fi] = (frames[fi] & 0xFE) | bit
    out_aw = wave.open(output_path, mode="wb")
    out_aw.setparams(params)
    out_aw.writeframes(bytes(frames))
    out_aw.close()

def ai_decode(audio_path, fernet_key=None):
    aw = wave.open(audio_path, mode="rb")
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()
    msg_len = 0
    for i in range(32):
        msg_len = (msg_len << 1) | (frames[i] & 0x01)
    bv = _block_variances(frames)
    if msg_len <= 0 or msg_len * 8 > len(bv):
        raise ValueError("No valid hidden message found.")
    chars = []
    cur = 0
    for bit_i in range(msg_len * 8):
        _, blk = bv[bit_i]
        fi = blk * BLOCK_SIZE
        cur = (cur << 1) | (frames[fi] & 0x01)
        if (bit_i + 1) % 8 == 0:
            chars.append(chr(cur) if cur < 128 else '?')
            cur = 0
    return "".join(chars)

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM 5: METADATA EMBEDDING (WAV chunk-based)
# ──────────────────────────────────────────────────────────────────────────────

def meta_capacity(wav_path):
    return 500000

def meta_encode(audio_path, output_path, secret, fernet_key=None):
    with open(audio_path, 'rb') as f:
        raw = bytearray(f.read())
    data = secret.encode('utf-8')
    chunk_id = b'note'
    chunk_size = len(data)
    chunk_bytes = chunk_id + struct.pack('<I', chunk_size) + data
    if chunk_size % 2 == 1:
        chunk_bytes += b'\x00'
    old_riff_size = struct.unpack('<I', raw[4:8])[0]
    new_riff_size = old_riff_size + len(chunk_bytes)
    struct.pack_into('<I', raw, 4, new_riff_size)
    raw.extend(chunk_bytes)
    with open(output_path, 'wb') as f:
        f.write(raw)

def meta_decode(audio_path, fernet_key=None):
    with open(audio_path, 'rb') as f:
        raw = f.read()
    pos = 12
    found_data = None
    while pos < len(raw) - 8:
        cid = raw[pos:pos + 4]
        csz = struct.unpack('<I', raw[pos + 4:pos + 8])[0]
        if cid == b'note':
            found_data = raw[pos + 8:pos + 8 + csz]
        pos += 8 + csz
        if csz % 2 == 1:
            pos += 1
    if found_data is None:
        raise ValueError("No metadata-embedded message found in this file.")
    return found_data.decode('utf-8')

# ──────────────────────────────────────────────────────────────────────────────
#  ANTI-FORENSICS: LSB Matching
# ──────────────────────────────────────────────────────────────────────────────

def apply_anti_forensics(frames, used_indices):
    """Randomize LSBs of non-message bytes using ±1 matching."""
    rng = random.Random()
    used = set(used_indices)
    for i in range(len(frames)):
        if i not in used:
            desired = rng.randint(0, 1)
            if (frames[i] & 0x01) != desired:
                if frames[i] == 0:
                    frames[i] += 1
                elif frames[i] == 255:
                    frames[i] -= 1
                else:
                    frames[i] += rng.choice([-1, 1])
    return frames

def get_used_indices_lsb(msg_len):
    return list(range(32 + msg_len * 8))

# ──────────────────────────────────────────────────────────────────────────────
#  STEGANALYSIS MODULE
# ──────────────────────────────────────────────────────────────────────────────

def analyze_file(wav_path):
    """Full steganalysis of a WAV file. Returns dict with all results."""
    aw = wave.open(wav_path, "rb")
    params = aw.getparams()
    frames = bytearray(aw.readframes(aw.getnframes()))
    aw.close()

    results = {
        "file": os.path.basename(wav_path),
        "frames": len(frames),
        "channels": params.nchannels,
        "sampwidth": params.sampwidth,
        "framerate": params.framerate,
    }

    # 1. LSB Ratio
    ones = sum(b & 0x01 for b in frames)
    zeros = len(frames) - ones
    ratio = ones / len(frames) if frames else 0
    results["lsb_ones"] = ones
    results["lsb_zeros"] = zeros
    results["lsb_ratio"] = ratio
    results["lsb_verdict"] = "Suspicious" if abs(ratio - 0.5) < 0.01 else "Normal"

    # 2. Chi-Square on Pairs of Values
    freq = [0] * 256
    for b in frames:
        freq[b] += 1
    chi_sq = 0.0
    df = 0
    for i in range(0, 256, 2):
        f0 = freq[i]
        f1 = freq[i + 1]
        expected = (f0 + f1) / 2.0
        if expected > 5:
            chi_sq += ((f0 - expected) ** 2 + (f1 - expected) ** 2) / expected
            df += 1
    chi_ratio = chi_sq / df if df > 0 else 999
    results["chi_square"] = round(chi_sq, 2)
    results["chi_df"] = df
    results["chi_ratio"] = round(chi_ratio, 4)

    # 3. Runs Test (sequential pattern)
    runs = 1
    for i in range(1, min(len(frames), 50000)):
        if (frames[i] & 0x01) != (frames[i - 1] & 0x01):
            runs += 1
    n_tested = min(len(frames), 50000)
    expected_runs = (n_tested + 1) / 2
    runs_ratio = runs / expected_runs if expected_runs > 0 else 1
    results["runs"] = runs
    results["runs_ratio"] = round(runs_ratio, 4)

    # 4. Entropy of LSBs
    if frames:
        p1 = ratio
        p0 = 1 - p1
        if 0 < p0 < 1 and 0 < p1 < 1:
            entropy = -(p0 * math.log2(p0) + p1 * math.log2(p1))
        else:
            entropy = 0.0
    else:
        entropy = 0.0
    results["lsb_entropy"] = round(entropy, 6)

    # 5. Overall Detection Score (0-100)
    score = 0
    if abs(ratio - 0.5) < 0.005:
        score += 35
    elif abs(ratio - 0.5) < 0.02:
        score += 20
    elif abs(ratio - 0.5) < 0.05:
        score += 10

    if chi_ratio < 0.5:
        score += 35
    elif chi_ratio < 1.5:
        score += 20
    elif chi_ratio < 3.0:
        score += 10

    if abs(runs_ratio - 1.0) < 0.02:
        score += 15
    elif abs(runs_ratio - 1.0) < 0.05:
        score += 10

    if entropy > 0.99:
        score += 15
    elif entropy > 0.95:
        score += 10

    results["detection_score"] = min(score, 100)
    if score >= 70:
        results["verdict"] = "HIGH — Likely contains hidden data"
    elif score >= 40:
        results["verdict"] = "MEDIUM — Possibly contains hidden data"
    else:
        results["verdict"] = "LOW — Likely clean"

    # 6. LSB histogram (first 256 samples)
    results["lsb_histogram"] = freq

    return results

# ──────────────────────────────────────────────────────────────────────────────
#  ALGORITHM REGISTRY
# ──────────────────────────────────────────────────────────────────────────────

ALGORITHMS = {
    "LSB Classic (1-bit)": {
        "encode": lsb_encode, "decode": lsb_decode, "capacity": lsb_capacity,
        "desc": "Standard LSB — 1 bit per sample byte. Maximum capacity."
    },
    "LSB Enhanced (2-bit)": {
        "encode": lsb2_encode, "decode": lsb2_decode, "capacity": lsb2_capacity,
        "desc": "Enhanced LSB — 2 bits per sample. 2× capacity, slightly less covert."
    },
    "Spread Spectrum": {
        "encode": spread_encode, "decode": spread_decode, "capacity": spread_capacity,
        "desc": "Randomized positions using key-derived seed. Harder to detect."
    },
    "AI-Adaptive": {
        "encode": ai_encode, "decode": ai_decode, "capacity": ai_capacity,
        "desc": "Embeds in high-noise regions. Best stealth, lower capacity."
    },
    "Metadata Embedding": {
        "encode": meta_encode, "decode": meta_decode, "capacity": meta_capacity,
        "desc": "Hides data in WAV metadata chunks. No audio modification."
    },
}

ALGO_NAMES = list(ALGORITHMS.keys())
