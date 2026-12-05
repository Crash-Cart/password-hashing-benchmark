# Hashcat GPU Cracking Benchmark Details

## Testing Environment

- **GPU:** NVIDIA GeForce RTX 3080 (12 GB LHR)
- **Tool:** Hashcat `v7.1.2` (CUDA 13.3)
- **Wordlist Size:** 25,958,122 candidate passwords (`passphrases.txt`)
- **Methodology:** Each target password was appended to the end of the wordlist so Hashcat processed the full 25.9M keyspace before recovery, measuring worst-case dictionary exhaustion time.

## Commands & Mode Notes

### 1. Salted MD5 (Mode `10`)

```bash
hashcat -m 10 -a 0 hash.txt passphrases.txt
```

- **Throughput:** `23,793.4 kH/s` (~23.8M H/s)
- **Elapsed Time:** `5 seconds`

### 2. PBKDF2-HMAC-SHA256 — 600,000 Iterations (Mode `10900`)

```bash
hashcat -m 10900 -a 0 hash.txt passphrases.txt
```

- **Throughput:** `5,871 H/s`
- **Elapsed Time:** `1 hour 13 minutes`

### 3. bcrypt — Cost Factor 12 (Mode `3200`)

```bash
hashcat -m 3200 -a 0 hash.txt passphrases.txt
```

- **Throughput:** `787 H/s` *(Mode `30600` measured `730 H/s`)*
- **Elapsed Time:** `9 hours 9 minutes`

### 4. Argon2id — PHC Reference Implementation (Mode `70000`)

```bash
hashcat -m 70000 -a 0 -w 4 argon.txt passphrases.txt
```

- **Parameters:** `v=19`, `m=65536` (64 MiB), `t=3`, `p=4`
- **Throughput:** `108 H/s`
- **Estimated Time (full 25.9M wordlist):** `~2 days 18 hours`
- **Mode Selection Note:** Mode `70000` implements the official Password Hashing Competition (PHC) reference specification used by `argon2-cffi`, preserving full memory-hard GPU resistance rather than simplified/non-standard variants.

## Summary Comparison

| Algorithm | Speed (H/s) | Relative Slowdown vs. MD5 | Full Wordlist Time |
| :--- | ---: | ---: | :--- |
| MD5 (salted) | 23,793,400 | 1× | 5s |
| PBKDF2-HMAC-SHA256 | 5,871 | ~4,053× | 1h 13m |
| bcrypt | 787 | ~30,233× | 9h 9m |
| Argon2id | 108 | **~220,309×** | ~2d 18h |
