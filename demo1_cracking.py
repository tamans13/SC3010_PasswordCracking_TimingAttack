#!/usr/bin/env python3
"""
DEMO 1 — Dictionary Attack on Unsalted MD5 Hashes
===================================================
Shows how quickly common passwords can be cracked when stored without
proper hashing. Run this first in the presentation.

Setup:  pip install -r requirements.txt
Run:    python demo1_cracking.py
"""

import hashlib
import math
import sys
import time

# ── CONFIG ──────────────────────────────────────────────────────────────────
ROCKYOU = "/Users/tams/Desktop/vscode proj/sc3010 presentation/rockyou.txt"
# Common alternative paths:
#   macOS Homebrew: /usr/local/share/wordlists/rockyou.txt
#   Or just: "rockyou.txt"  (if copied to this folder)
# ────────────────────────────────────────────────────────────────────────────


def md5(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def password_entropy(password: str) -> float:
    charset = 0
    if any(c.islower() for c in password): charset += 26
    if any(c.isupper() for c in password): charset += 26
    if any(c.isdigit() for c in password): charset += 10
    if any(not c.isalnum() for c in password): charset += 32
    return len(password) * math.log2(charset) if charset else 0


def crack_time_estimate(entropy_bits: float, hashes_per_sec: float) -> str:
    seconds = (2 ** entropy_bits) / (2 * hashes_per_sec)  # average case
    if seconds < 60:     return f"{seconds:.1f} seconds"
    if seconds < 3600:   return f"{seconds/60:.1f} minutes"
    if seconds < 86400:  return f"{seconds/3600:.1f} hours"
    if seconds < 2592000: return f"{seconds/86400:.1f} days"
    return f"{seconds/2592000:.1f} months"


def dictionary_attack(target_hash: str, wordlist: str) -> tuple[str | None, int, float]:
    attempts = 0
    start = time.perf_counter()
    try:
        with open(wordlist, "r", errors="ignore") as f:
            for line in f:
                word = line.strip()
                if not word:
                    continue
                if md5(word) == target_hash:
                    return word, attempts, time.perf_counter() - start
                attempts += 1
    except FileNotFoundError:
        print(f"\n[!] Wordlist not found at: {wordlist}")
        print("    Edit ROCKYOU path at the top of this file.")
        sys.exit(1)

    return None, attempts, time.perf_counter() - start


if __name__ == "__main__":
    TARGETS = [
        "password123",
        "iloveyou",
        "sunshine",
    ]

    # Benchmark MD5 throughput on this machine — used for entropy estimates below
    _N = 200_000
    _start = time.perf_counter()
    for _ in range(_N):
        hashlib.md5(b"x").digest()
    MD5_RATE = int(_N / (time.perf_counter() - _start))

    print()
    print("=" * 62)
    print("  DEMO 1  |  Dictionary Attack — Unsalted MD5")
    print("=" * 62)
    print(f"\n  Wordlist      : {ROCKYOU}")
    print(f"  Algorithm     : MD5  (unsalted — no salt, no stretching)")
    print(f"  MD5 throughput: {MD5_RATE:,} hashes/sec on this machine\n")

    for pw in TARGETS:
        target_hash = md5(pw)
        print(f"  [*] Target hash : {target_hash}")
        print(f"      (actual pw)  : '{pw}'  ← attacker does NOT know this")

        cracked, attempts, elapsed = dictionary_attack(target_hash, ROCKYOU)

        if cracked:
            rate = int(attempts / elapsed) if elapsed > 0 else MD5_RATE
            print(f"  [+] CRACKED      : '{cracked}'")
            print(f"      {attempts:>9,} attempts | {elapsed:.3f}s | {rate:,} hashes/sec")
        else:
            print(f"  [-] Not found after {attempts:,} attempts ({elapsed:.1f}s)")

        bits = password_entropy(pw)
        print(f"      Entropy  : {bits:.1f} bits  →  brute-force @ {MD5_RATE:,} h/s: "
              f"{crack_time_estimate(bits, MD5_RATE)}")
        print()

    print("  Takeaway: entropy tells you the *theoretical* search space.")
    print("  Dictionary attacks ignore entropy entirely — they exploit the")
    print("  fact that humans choose predictable passwords, not random ones.")
    print()
