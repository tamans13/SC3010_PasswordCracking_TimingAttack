#!/usr/bin/env python3
"""
DEMO 3 — Timing Side-Channel Attack on Password Comparison
============================================================
Shows that even a logically correct comparison function can leak secrets
through measurable execution time differences.

  3A: Timing attack — recover a secret string byte-by-byte
  3B: Defense — hmac.compare_digest (constant-time) produces flat timing
  3C: Matplotlib plot saved as timing_attack_results.png

Setup:  pip install -r requirements.txt
Run:    python demo3_timing_attack.py

Academic references:
  - Brumley & Boneh (2003): "Remote Timing Attacks Are Practical"
    https://crypto.stanford.edu/~dabo/papers/ssl-timing.pdf
  - Crosby et al. (2009): "Opportunities and Limits of Remote Timing Attacks"
"""

import hashlib
import hmac
import statistics
import time

import matplotlib.gridspec as gridspec
import matplotlib.pyplot as plt

# ── CONFIG ───────────────────────────────────────────────────────────────────
SECRET  = b"key9"   # 4-char secret the attacker wants to recover
CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"
TRIALS  = 1000      # timing samples per candidate character (1000 for live demo reliability)
# ─────────────────────────────────────────────────────────────────────────────


# ── COMPARISON FUNCTIONS ──────────────────────────────────────────────────────

def vulnerable_compare(a: bytes, b: bytes) -> bool:
    """
    Early-exit comparison — returns False as soon as a mismatched byte is found.
    This leaks timing information: more matching bytes = more iterations = more time.

    Structure mirrors the real vulnerability:
      1. Check the byte — if mismatch, return immediately (no extra work)
      2. Only MATCHING bytes proceed to the next iteration and do additional work

    Per-iteration work (hashlib.md5 on 4 bytes, ~2–5 µs) scales up nanosecond-level
    CPU differences to microseconds so they're visible without a rack of hardware.
    Real-world attacks (Brumley & Boneh 2003) recover keys over a network using
    the same statistical technique with millions of samples.
    """
    if len(a) != len(b):
        return False
    for x, y in zip(a, b):
        if x != y:
            return False                            # exits immediately — no extra work
        hashlib.md5(bytes([x, y, 0, 0])).digest()  # only matching bytes reach here
    return True


def secure_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time comparison — always examines every byte regardless of mismatches.
    Python's hmac.compare_digest is implemented in C and takes the same amount
    of time whether 0 bytes match or all bytes match.
    """
    return hmac.compare_digest(a, b)


# ── TIMING MEASUREMENT ────────────────────────────────────────────────────────

def measure(func, guess: bytes, trials: int = TRIALS) -> float:
    """Return the median execution time of func(guess, SECRET) in nanoseconds."""
    times = []
    for _ in range(trials):
        t0 = time.perf_counter_ns()
        func(guess, SECRET)
        times.append(time.perf_counter_ns() - t0)
    return statistics.median(times)


# ── ATTACK ────────────────────────────────────────────────────────────────────

def timing_attack() -> tuple[str, dict]:
    """
    Recover SECRET one byte at a time.

    For each position:
      1. Hold known-good prefix fixed.
      2. Try every candidate character in CHARSET.
      3. The candidate that consistently takes the LONGEST is most likely correct
         (it passed the current position and reached the next iteration).
    """
    print()
    print("=" * 62)
    print("  DEMO 3A  |  Timing Attack — Recovering Secret Byte-by-Byte")
    print("=" * 62)
    print(f"\n  Secret length : {len(SECRET)} chars")
    print(f"  Charset       : {len(CHARSET)} candidates ({CHARSET})")
    print(f"  Samples/guess : {TRIALS}")
    print(f"\n  Running... (takes ~{len(SECRET) * len(CHARSET) * TRIALS * 4 // 1_000_000 + 2}s)\n")

    recovered    = ""
    position_data: dict[int, tuple[dict, str, str]] = {}

    for pos in range(len(SECRET)):
        timings: dict[str, float] = {}

        for c in CHARSET:
            # Build a full-length guess: known prefix + candidate + zero padding
            guess = (recovered + c).encode().ljust(len(SECRET), b"\x00")
            timings[c] = measure(vulnerable_compare, guess)

        best    = max(timings, key=timings.get)
        correct = chr(SECRET[pos])
        recovered += best
        position_data[pos] = (timings, best, correct)

        status = "✓" if best == correct else "✗ (noise — increase TRIALS)"
        print(
            f"  Position {pos}: guessed '{best}'  correct '{correct}'  [{status}]"
            f"  — top timing {timings[best]/1_000:.1f} µs"
        )

    print()
    print(f"  [+] Recovered : '{recovered}'")
    print(f"  [+] Actual    : '{SECRET.decode()}'")

    return recovered, position_data


# ── DEFENSE ──────────────────────────────────────────────────────────────────

def defense_constant_time() -> dict[str, float]:
    """Run the same attack loop against hmac.compare_digest — expect flat timing."""
    print()
    print("=" * 62)
    print("  DEMO 3B  |  Defense — Constant-Time (hmac.compare_digest)")
    print("=" * 62)
    print(f"\n  Same attack methodology; only the comparison function changes.\n")

    timings: dict[str, float] = {}
    for c in CHARSET:
        guess = c.encode().ljust(len(SECRET), b"\x00")
        timings[c] = measure(secure_compare, guess)

    best  = max(timings, key=timings.get)
    worst = min(timings, key=timings.get)
    spread_ns = timings[best] - timings[worst]

    print(f"  Max timing : {timings[best]/1_000:.2f} µs  (char '{best}')")
    print(f"  Min timing : {timings[worst]/1_000:.2f} µs  (char '{worst}')")
    print(f"  Spread     : {spread_ns/1_000:.2f} µs  ← statistical noise only, no signal")
    print(f"\n  Attack fails: no candidate stands out. The correct byte is undetectable.")

    return timings


# ── PLOT ─────────────────────────────────────────────────────────────────────

def plot_results(position_data: dict, secure_timings: dict[str, float]) -> None:
    """Side-by-side bar charts: vulnerable (one tall bar) vs. secure (flat)."""

    pos0_timings, best0, correct0 = position_data[0]

    chars    = list(pos0_timings.keys())
    vuln_us  = [pos0_timings[c] / 1_000 for c in chars]
    secure_us = [secure_timings.get(c, 0) / 1_000 for c in chars]

    # Use the same y-axis for direct visual comparison
    y_max = max(vuln_us) * 1.15

    colors_vuln = ["#e74c3c" if c == correct0 else "#3498db" for c in chars]

    fig = plt.figure(figsize=(13, 5))
    fig.suptitle(
        "Timing Side-Channel: Vulnerable vs. Constant-Time Comparison  (position 0)",
        fontsize=13,
        fontweight="bold",
    )
    gs = gridspec.GridSpec(1, 2, wspace=0.35)

    # ── Left: vulnerable_compare ──────────────────────────────────────
    ax1 = fig.add_subplot(gs[0])
    ax1.bar(range(len(chars)), vuln_us, color=colors_vuln, edgecolor="none", width=0.8)
    ax1.set_xticks(range(len(chars)))
    ax1.set_xticklabels(chars, fontsize=7)
    ax1.set_xlabel("Candidate character")
    ax1.set_ylabel("Median time (µs)")
    ax1.set_ylim(0, y_max)
    ax1.set_title(
        f"vulnerable_compare()\ncorrect char '{correct0}' leaks via timing  (red bar)",
        fontsize=10,
    )
    # Annotate the winning bar
    correct_idx = chars.index(correct0)
    ax1.annotate(
        f"'{correct0}'\n{vuln_us[correct_idx]:.1f} µs",
        xy=(correct_idx, vuln_us[correct_idx]),
        xytext=(correct_idx + (3 if correct_idx < len(chars) // 2 else -6), y_max * 0.85),
        fontsize=8,
        color="#c0392b",
        arrowprops=dict(arrowstyle="->", color="#c0392b", lw=1.2),
    )

    # ── Right: secure_compare ─────────────────────────────────────────
    ax2 = fig.add_subplot(gs[1])
    ax2.bar(range(len(chars)), secure_us, color="#2ecc71", edgecolor="none", width=0.8)
    ax2.set_xticks(range(len(chars)))
    ax2.set_xticklabels(chars, fontsize=7)
    ax2.set_xlabel("Candidate character")
    ax2.set_ylabel("Median time (µs)")
    ax2.set_ylim(0, y_max)
    ax2.set_title(
        "hmac.compare_digest()\ntiming is flat — no character stands out",
        fontsize=10,
    )

    plt.savefig("timing_attack_results.png", dpi=150, bbox_inches="tight")
    print()
    print(f"  [i] Plot saved → timing_attack_results.png")
    plt.show()


# ── MAIN ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    recovered, position_data = timing_attack()
    secure_timings            = defense_constant_time()
    plot_results(position_data, secure_timings)
