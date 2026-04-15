#!/usr/bin/env python3
"""
DEMO 2 — Password Storage Defense
===================================
Part A: Why salting defeats rainbow tables
Part B: Work factor benchmark — MD5 vs PBKDF2 vs bcrypt vs Argon2

Setup:  pip install -r requirements.txt
Run:    python demo2_defense.py
"""

import hashlib
import os
import time

import bcrypt
from argon2 import PasswordHasher

PASSWORD = b"password123"
PBKDF2_ITERS = 100_000

# A small sample of the most common real-world passwords (from rockyou / HaveIBeenPwned).
# In a real attack this table would contain billions of entries built offline.
_COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "iloveyou", "trustno1",
    "letmein", "monkey", "1234567890", "master", "sunshine", "ashley", "bailey",
    "passw0rd", "shadow", "superman", "michael", "football", "password123",
    "welcome", "login", "admin", "abc123", "mustang", "access", "shadow",
    "696969", "batman", "hello", "charlie", "donald", "password1",
]


def build_rainbow_table(passwords: list[str]) -> dict[str, str]:
    """Precompute hash → plaintext for every entry (done offline by attacker)."""
    return {hashlib.md5(pw.encode()).hexdigest(): pw for pw in passwords}


# ── PART A: SALTING ─────────────────────────────────────────────────────────

def demo_salting() -> None:
    print()
    print("=" * 62)
    print("  DEMO 2A  |  Salting Defeats Rainbow Tables")
    print("=" * 62)

    # ── Rainbow table attack ──────────────────────────────────────────
    # Build the table (attacker does this ONCE offline, then reuses forever).
    # Technically a rainbow table uses hash chains to trade space for time;
    # the core property being demonstrated is the same: O(1) lookup per hash.
    t0 = time.perf_counter()
    table = build_rainbow_table(_COMMON_PASSWORDS)
    build_time = (time.perf_counter() - t0) * 1000

    print(f"\n  [!] Rainbow Table Attack (precomputed offline):")
    print(f"      {len(table)} entries built in {build_time:.2f}ms  "
          f"← attacker pays this cost once, reuses forever")

    for victim in ["password123", "iloveyou", "sunshine"]:
        h = hashlib.md5(victim.encode()).hexdigest()
        found = table.get(h)
        print(f"      Lookup {h[:20]}...  →  '{found}'  ← O(1) instant")

    # Without salt — same password always produces the same hash.
    # An attacker can precompute a table of (hash → password) mappings
    # and look up any hash in the entire user database instantly.
    h1 = hashlib.md5(PASSWORD).hexdigest()
    h2 = hashlib.md5(PASSWORD).hexdigest()
    print(f"\n  [!] MD5, no salt — two users both use 'password123':")
    print(f"      User A hash : {h1}")
    print(f"      User B hash : {h2}")
    print(f"      Identical   : {h1 == h2}  ← one table lookup cracks both users simultaneously")

    # With a random per-user salt — same password produces different hashes.
    # The attacker must crack each user's hash independently.
    def store(pw: bytes) -> str:
        salt  = os.urandom(16)                                          # 128-bit random salt
        digest = hashlib.pbkdf2_hmac("sha256", pw, salt, PBKDF2_ITERS) # stretch + bind salt
        return salt.hex() + ":" + digest.hex()                         # store both together

    def verify(pw: bytes, stored: str) -> bool:
        salt_hex, hash_hex = stored.split(":")
        salt   = bytes.fromhex(salt_hex)
        check  = hashlib.pbkdf2_hmac("sha256", pw, salt, PBKDF2_ITERS)
        return check.hex() == hash_hex

    h3 = store(PASSWORD)
    h4 = store(PASSWORD)
    print(f"\n  [✓] PBKDF2 + unique salt — same password, two users:")
    print(f"      User A : {h3[:52]}...")
    print(f"      User B : {h4[:52]}...")
    print(f"      Identical: {h3 == h4}  ← rainbow tables are useless; must crack each separately")
    print(f"\n  [✓] Verification of 'password123' against stored hash: {verify(PASSWORD, h3)}")

    # Same rainbow table lookup against salted hashes — should find nothing
    salt_hash_only = h3.split(":")[1]   # strip the salt prefix to get just the hash portion
    found_salted = table.get(salt_hash_only)
    print(f"\n  [!] Rainbow table lookup on salted hash: {found_salted}  "
          f"← table is useless; salt is not in the precomputed inputs")


# ── PART B: WORK FACTOR ──────────────────────────────────────────────────────

def demo_work_factor() -> None:
    print()
    print("=" * 62)
    print("  DEMO 2B  |  Work Factor — How Slow Should Hashing Be?")
    print("=" * 62)
    print(f"\n  Benchmarking single-hash latency for '{PASSWORD.decode()}':\n")

    # ── MD5 ──────────────────────────────────────────────────────────
    N = 50_000
    start = time.perf_counter()
    for _ in range(N):
        hashlib.md5(PASSWORD).hexdigest()
    md5_per_s = N / (time.perf_counter() - start)
    md5_us    = 1e6 / md5_per_s

    print(f"  MD5      : {md5_us:>7.2f} µs/hash  →  {md5_per_s:>12,.0f} hashes/sec (this machine)")
    print(f"             High-end GPU: ~10 BILLION/sec — 'password123' falls in milliseconds")

    # ── PBKDF2 (100k rounds) ─────────────────────────────────────────
    start = time.perf_counter()
    hashlib.pbkdf2_hmac("sha256", PASSWORD, b"demo_salt", PBKDF2_ITERS)
    pbkdf2_ms = (time.perf_counter() - start) * 1000

    print(f"\n  PBKDF2   : {pbkdf2_ms:>7.0f} ms/hash  →  {1000/pbkdf2_ms:>12.1f} hashes/sec")
    print(f"             100,000 rounds of SHA-256 per attempt; iteration count is configurable")

    # ── bcrypt (cost 12) ─────────────────────────────────────────────
    start = time.perf_counter()
    bcrypt.hashpw(PASSWORD, bcrypt.gensalt(rounds=12))
    bcrypt_ms = (time.perf_counter() - start) * 1000

    print(f"\n  bcrypt   : {bcrypt_ms:>7.0f} ms/hash  →  {1000/bcrypt_ms:>12.1f} hashes/sec")
    print(f"             Cost factor=12 (doubles with each increment). ~100ms is the modern target")

    # ── Argon2 ───────────────────────────────────────────────────────
    ph = PasswordHasher(time_cost=2, memory_cost=65_536, parallelism=2)
    start = time.perf_counter()
    ph.hash(PASSWORD.decode())
    argon2_ms = (time.perf_counter() - start) * 1000

    print(f"\n  Argon2id : {argon2_ms:>7.0f} ms/hash  →  {1000/argon2_ms:>12.1f} hashes/sec")
    print(f"             Memory-hard (64 MB required per hash) — GPU parallelism largely useless")
    print(f"             OWASP 2024 recommended default for new systems")

    # ── Takeaway ─────────────────────────────────────────────────────
    ratio = md5_per_s / (1000 / bcrypt_ms)
    print()
    print(f"  Takeaway : MD5 is {ratio:,.0f}× faster than bcrypt on this machine.")
    print(f"             That multiplier is the attacker's extra guess budget.")
    print(f"             Argon2 also burns GPU memory, not just time.")
    print()


if __name__ == "__main__":
    demo_salting()
    demo_work_factor()
