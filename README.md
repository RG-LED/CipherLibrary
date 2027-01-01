# CipherLibrary
Cipher-related toolbox

- Designed mainly for embedded environment
- Avoiding dynamic memory allocation such as `malloc` and `new`

If you found any bug or have any comment or request, please let me know.

## Including...

### Symmetric Encryption
- AES-CBC: AES encryption in Cipher Block Chaining mode.
- AES-CBC (2-share): AES-CBC with two-share masked implementation.
- AES-CTR: AES encryption in Counter mode.
- AES-KW/KWP: AES-based key wrapping with or without padding.
- AES-XTS: AES encryption mode for storage devices.
- ChaCha20: Stream cipher based on ARX operations.
- HCTR2: Length-preserving encryption for wide data blocks.
- XChaCha20: Extended-nonce variant of ChaCha20.

### Authenticated Encryption (AEAD)
- AES-CCM: Authenticated encryption combining CTR mode and CBC-MAC.
- AES-GCM: Authenticated encryption using Galois/Counter Mode.
- AES-GCM-SIV: Nonce-misuse-resistant authenticated encryption.
- AES-SIV: Misuse-resistant authenticated encryption using synthetic IV.
- Ascon-128: Lightweight authenticated encryption algorithm.
- Ascon-128a: Lightweight authenticated encryption with a higher data rate.
- Ascon-AEAD128: Standardized lightweight authenticated encryption.
- ChaCha20-Poly1305: Authenticated encryption combining ChaCha20 and Poly1305.
- XChaCha20-Poly1305: Authenticated encryption using XChaCha20 and Poly1305.

### Hash Functions and XOFs
- Ascon-CXOF128: Customizable extendable-output function.
- Ascon-HASH: Lightweight cryptographic hash function.
- Ascon-HASH256: Standardized 256-bit cryptographic hash function.
- Ascon-HASHa: Faster variant of Ascon-HASH.
- Ascon-XOF: Lightweight extendable-output function.
- Ascon-XOF128: Standardized extendable-output function.
- Ascon-XOFa: Faster variant of Ascon-XOF.
- Blake2b: Fast cryptographic hash function optimized for 64-bit platforms.
- Blake2s: Fast cryptographic hash function optimized for smaller platforms.
- Blake3: Highly parallelizable cryptographic hash function.
- cSHAKE-128/256: Customizable extendable-output hash functions.
- MD5: Legacy 128-bit hash function (cryptographically broken).
- SHA1: Legacy 160-bit cryptographic hash function.
- SHA2-224/256/384/512/512-224/512-256: SHA-2 family of hash functions.
- SHA3-224/256/384/512: SHA-3 family of Keccak-based hash functions.
- SHAKE-128/256: SHA-3-based extendable-output functions.

### Message Authentication Codes (MAC)
- AES-CMAC: Message authentication code based on AES.
- HMAC: Hash-based message authentication code.
- HMAC-SHA256: HMAC using SHA-256.
- KMAC-128/256: SHA-3-based keyed message authentication codes.
- Poly1305: One-time polynomial message authentication code.
- SipHash/HalfSipHash: Lightweight keyed hash functions for short messages.

### Key Derivation Functions (KDF)
- HKDF: HMAC-based key derivation function.
- KDF-CMAC: Key derivation function based on CMAC.
- KDF-HMAC: Key derivation function based on HMAC.
- KDF-KMAC: Key derivation function based on KMAC.

### Password Hashing and Derivation
- Argon2id: Memory-hard password hashing and key derivation.
- PBKDF2: Password-based key derivation function.

### Key Agreement and Encapsulation
- ECDH: Elliptic Curve Diffie-Hellman key agreement.
- KEM API: Common interface for key encapsulation mechanisms.
- ML-KEM512/768/1024: Post-quantum lattice-based key encapsulation.
- X25519: Elliptic-curve key agreement using Curve25519.
- X448: Elliptic-curve key agreement using Curve448.

### Digital Signatures
- ECDSA: Elliptic Curve Digital Signature Algorithm.
- Ed25519: Edwards-curve digital signature algorithm using Curve25519.
- Ed448: Edwards-curve digital signature algorithm using Curve448.
- ML-DSA-44/65/87: Post-quantum lattice-based digital signatures.
- RSA2048-PSS: RSA-2048 digital signatures using PSS with SHA-256.
- SLH-DSA128/192/256: Post-quantum stateless hash-based digital signatures.

### Public-Key Encryption
- HPKE: Hybrid Public Key Encryption (RFC 9180).
- RSA2048-OAEP: RSA-2048 encryption and decryption using OAEP with SHA-256.

### Cryptographic Primitives
- GHASH: Polynomial-based authentication function used in GCM.

### Encoding and Decoding
- ASN.1 encoder/decoder: Encoding and decoding of ASN.1 data structures.
- BASE64 encoder/decoder: Binary-to-text encoding and decoding.

### Security Protocols
- TLS 1.3: Transport Layer Security protocol version 1.3.

### Primitives
- Ristretto255: Prime-order group abstraction over Edwards25519.
