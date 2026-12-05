# Password Hashing & GPU Cracking Benchmark

Python CLI (`hasher.py`) and empirical Hashcat GPU benchmark comparing **salted MD5**, **PBKDF2-HMAC-SHA256**, **bcrypt**, and **Argon2id** against **25,958,122 candidate passwords** on an NVIDIA RTX 3080 (12 GB LHR).

## Executive Summary

Password hash generation speed is not a reliable proxy for security—what matters in a credential database breach is how effectively the algorithm throttles offline GPU cracking. Under worst-case dictionary attack conditions (target credential appended to the end of a 25.9M-entry wordlist), **Argon2id ran ~220,000× slower than salted MD5**, validating **OWASP** password storage guidance for modern authentication systems.

## Benchmark Results (NVIDIA RTX 3080 · 25.9M Passwords)

| Algorithm | Hashcat Mode | Throughput | Time to Exhaust 25.9M Wordlist | Security Assessment |
| :--- | :---: | :---: | :---: | :--- |
| **Salted MD5** | `10` | 23,793,400 H/s | **5 seconds** | Unsuitable for password storage |
| **PBKDF2-HMAC-SHA256** (600,000 iter.) | `10900` | 5,871 H/s | **1 hour 13 min** | Acceptable legacy/FIPS option |
| **bcrypt** (cost 12) | `3200` | 787 H/s | **9 hours 9 min** | Strong legacy option |
| **Argon2id** (`m=65536, t=3, p=4`) | `70000` (PHC ref.) | **108 H/s** | **2 days 18 hours (est.)** | **Recommended (OWASP primary)** |

See [docs/benchmark_results.md](docs/benchmark_results.md) for full Hashcat parameters, test methodology, and hardware details.

## Policy & GRC Takeaways

- **Eliminate fast hashes:** Legacy MD5 (even salted) offers virtually zero post-breach response window—attackers recover credentials in seconds on consumer GPU hardware.
- **Prefer memory-hard KDFs:** Argon2id's memory-hardness neutralizes GPU parallelism, buying incident responders days instead of seconds to detect exposure, force password resets, and rotate credentials.
- **Compliance alignment:** Aligns with OWASP Password Storage Cheat Sheet recommendations (Argon2id preferred; PBKDF2-HMAC-SHA256 with ≥600,000 iterations where FIPS 140-3 constraints apply).

## CLI Usage (`hasher.py`)

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Hash & Store a Password

```bash
# Hash with Argon2id
python3 hasher.py --argon2 --user demo_user --input 'ExamplePassphrase!'

# Hash across all four algorithms and print generation timings
python3 hasher.py --all --user demo_user --input 'ExamplePassphrase!'
```

### Verify a Stored Password

```bash
python3 hasher.py --all --user demo_user --verify 'ExamplePassphrase!'
```

> Hashes are written locally to `stored_hashes.json` (git-ignored) for isolated lab testing.

## Repository Structure

- `hasher.py` — Interactive CLI implementing salted MD5, PBKDF2-HMAC-SHA256 (600k iterations), bcrypt, and Argon2id with `time.perf_counter()` timing and verification.
- `requirements.txt` — Python package dependencies (`argon2-cffi`, `bcrypt`).
- `docs/benchmark_results.md` — Detailed RTX 3080 Hashcat commands, modes, and analysis.
