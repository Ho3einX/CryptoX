# Secure Message Vault (Educational Custom Crypto in Pure PHP)

## Security Disclaimer
This repository is an educational demonstration of manual cryptography design and implementation.

It is intentionally built **without** industry-standard cryptographic libraries and therefore is **not safe for production use**.

Do not use this code to protect real secrets, real users, or compliance-sensitive data.

## Project Structure
```
/core
  Cipher.php
  Hash.php
  KeyDerivation.php
  Integrity.php
  Utils.php

/app
  register.php
  login.php
  store.php
  retrieve.php

/config
  database.php
```

## What This Project Demonstrates
1. Manual password hashing (custom deterministic hash + salt + rounds).
2. Manual key derivation from password + salt.
3. Manual symmetric encryption:
   - XOR operations
   - Vigenere-style byte shifts
   - Bitwise rotations and nibble swaps
   - Block processing
   - PKCS7-style manual padding
   - CBC-style chaining with IV
4. Manual integrity tag (HMAC-style construction using the custom hash).
5. Basic web security controls:
   - PDO prepared statements (SQL injection prevention)
   - CSRF token validation
   - session hardening options
   - timing-attack-aware comparison function

## Encryption Algorithm Design (Core/Cipher.php)
The custom block cipher uses 16-byte blocks and 6 rounds.

Per round:
1. **Vigenere-style shift**:
   - Each byte is shifted by a key-derived amount:
   - `value = (value + shift) mod 256`
2. **XOR stream mix**:
   - A second key schedule and round constants are XORed into the byte.
3. **Bitwise diffusion**:
   - 8-bit rotate-left by key-dependent distance.
   - Nibble swap (`abcd efgh -> efgh abcd`).
4. **Block permutation**:
   - Byte positions are permuted using an invertible mapping modulo 16.
5. **Forward chain mix**:
   - Each byte is XORed with the previous mixed byte (round seed for first byte).

Cipher mode:
- CBC-style chaining:
  - Before block encryption, plaintext block XORs previous ciphertext block.
  - First block uses random IV (pseudo-random, educational only).

Padding:
- PKCS7-style padding is applied manually and validated on decrypt.

## Hash Function Design (Core/Hash.php)
Custom 256-bit educational hash:
1. Message padding to 64-byte blocks with `0x80`, zeroes, and 64-bit length.
2. 32-bit word extraction from each block.
3. Multi-round compression using:
   - XOR
   - left rotations
   - shifts
   - modular addition over `2^32`
4. Round-dependent word and state mixing.
5. Final state emitted as 64 hex chars.

This is deterministic but not cryptographically reviewed.

## Key Derivation Design (Core/KeyDerivation.php)
Two derivation paths:
1. **Password storage hash**:
   - `salt + password + domain string` through many hash rounds.
2. **Encryption key derivation**:
   - iterative expand process from `password + salt + context`.
   - repeated hash rounds per block until desired key length is reached.

Result:
- 32-byte binary key used by cipher and integrity tag generation.

## Integrity Tag Design (Core/Integrity.php)
HMAC-style custom MAC:
1. Key normalized to 64 bytes.
2. `inner = Hash((key XOR ipad) || data)`
3. `tag = Hash((key XOR opad) || innerDigestBytes)`

Stored with each message:
- `iv_hex`
- `ciphertext_hex`
- `tag_hex`

Decryption flow validates the tag before decrypting.

## Security Flow
### Registration
1. User submits password.
2. Salt is generated manually.
3. Salted password is custom-hashed with rounds.
4. Store `salt`, `password_hash`, and `password_rounds`.

### Login
1. Recompute hash with stored salt and rounds.
2. Compare using timing-aware compare function.
3. If valid, start authenticated session.

### Message Storage
1. Verify account password again.
2. Derive encryption key from password + user salt.
3. Encrypt message with custom cipher + IV.
4. Compute integrity tag over IV + ciphertext.
5. Store encrypted record.

### Message Retrieval
1. Verify user ownership + password.
2. Derive same key.
3. Verify integrity tag.
4. Decrypt and remove padding.
5. Return plaintext only on successful verification.

## Why This Must Not Be Used in Production
1. No formal security proofs.
2. No peer-reviewed primitives.
3. Custom PRNG is weak.
4. Side-channel hardening is incomplete.
5. No authenticated encryption standard (AES-GCM/ChaCha20-Poly1305).
6. No memory-hard password hashing (Argon2/scrypt/bcrypt).
7. Implementation has not undergone cryptanalysis, fuzzing, or external audit.

## How Real-World Cryptography Differs
Production systems use vetted, heavily-reviewed primitives and protocols:
1. Password hashing: Argon2id/bcrypt/scrypt with per-user salts and proper cost tuning.
2. Symmetric encryption: AES-GCM or ChaCha20-Poly1305 from audited libraries.
3. Key derivation: HKDF/PBKDF2/Argon2id with strict parameter selection.
4. Randomness: CSPRNG (`random_bytes` / OS entropy).
5. Threat-model-driven engineering with audits, tests, and standards compliance.

## Run Instructions
1. Start PHP server from repo root:
   ```bash
   php -S localhost:8000 -t app
   ```
2. Open:
   - `http://localhost:8000/register.php`
   - `http://localhost:8000/login.php`
   - `http://localhost:8000/store.php`
   - `http://localhost:8000/retrieve.php`

SQLite database is created automatically at `data/vault.sqlite`.
