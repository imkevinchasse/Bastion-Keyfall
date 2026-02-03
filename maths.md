# Mathematical Specifications (BES-004)

## 1. Cryptographic Primitives

| Primitive | Implementation | Purpose |
| :--- | :--- | :--- |
| **KDF** | Argon2id | User Passphrase $\rightarrow$ Root Key |
| **KDF (Sub-keys)** | HKDF-SHA256 | Root Key $\rightarrow$ Service Keys |
| **Encryption (Payload)** | AES-256-GCM | Confidentiality & Integrity of Data Blocks |
| **Encryption (Fragments)** | AES-256-CTR | Obfuscation of Recognition Shares (High entropy) |
| **PRF** | HMAC-SHA256 | Deterministic placement of blocks |
| **Signatures** | Ed25519 | Origin Attestation |
| **Sharing Scheme** | Shamir (GF($2^8$)) | Threshold Recognition |

---

## 2. Key Derivation

### 2.1 Root Key Derivation
To prevent brute-force attacks, the Root Key ($K_{root}$) is derived using the memory-hard Argon2id algorithm.

$$
K_{root} = \text{Argon2id}(P, S_{fixed}, t, m, p)
$$

Where:
*   $P$: User Passphrase (UTF-8 string, trimmed).
*   $S_{fixed}$: "BASTION_PROTOCOL_V1_SALT" (Ensures users with same password generate same keys on different devices).
*   $t$ (Iterations): 10
*   $m$ (Memory): 65536 KiB (64 MB)
*   $p$ (Parallelism): 1
*   Output Length: 32 bytes (256 bits).

### 2.2 Sub-Key Hierarchy
Keys are derived via HKDF-SHA256 expansion:

1.  **Recognition Key ($K_{rec}$)**:
    $$ K_{rec} = \text{HKDF}(K_{root}, \text{"BastionRecognition"}, \text{"BES-004-REC"}) $$
    *Used for PRF calculations and HMAC Tags.*

2.  **Encryption Key ($K_{enc}$)**:
    $$ K_{enc} = \text{HKDF}(K_{root}, \text{"BastionEncryption"}, \text{"BES-004-ENC"}) $$
    *Used for AES-GCM block encryption.*

3.  **Fragment Key ($K_{frag}$)**:
    $$ K_{frag} = \text{HKDF}(K_{root}, \text{"BastionFragments"}, \text{"BES-004-FRAG"}) $$
    *Used for AES-CTR fragment encryption.*

---

## 3. Envelope Geometry

The Artifact Envelope is a linear sequence of fixed-size blocks.

*   $B_{size} = 4096$ bytes.
*   $L_{env} = \text{Total Byte Length of File}$.
*   $N_{blocks} = \lfloor L_{env} / B_{size} \rfloor$.

### 3.1 Anchor Determination (PRF)
The "Anchor" holds the encrypted metadata (file name, type, layout seed). Its position must be deterministic based on the keys and the file size, but random to an observer.

$$
I_{anchor} = \text{HMAC}(K_{rec}, \text{LittleEndian}(L_{env})) \pmod{N_{blocks}}
$$

The input to the HMAC is the 4-byte little-endian representation of the effective file size. The result is treated as a 32-bit integer and modulo-reduced to a valid block index.

### 3.2 Recognition Indices
We distribute $k=5$ fragments. Their positions are calculated iteratively.

For $j = 0 \dots 4$:
$$
\text{Context}_j = \text{LittleEndian}(N_{blocks}) \parallel \text{LittleEndian}(j)
$$
$$
I_{frag_j} = \text{HMAC}(K_{rec}, \text{Context}_j) \pmod{N_{blocks}}
$$

*Collision Resolution*: If $I_{frag_j}$ collides with $I_{anchor}$ or previous $I_{frag}$, increment linearly: $I = (I + 1) \pmod{N_{blocks}}$ until free.

---

## 4. Recognition Logic (Shamir's Secret Sharing)

### 4.1 The Secret
The "Secret" to be shared is a Recognition Tag ($T_{rec}$):
$$ T_{rec} = \text{HMAC}(K_{rec}, \text{"BES-004-TAG"}) $$

### 4.2 Splitting
We operate in Galois Field $GF(2^8)$ with primitive polynomial $P(x) = x^8 + x^4 + x^3 + x + 1$ (0x11b).

The secret $S$ is a sequence of bytes. For each byte $S_i$:
1.  Construct a polynomial $f_i(x)$ of degree $t-1$ (threshold $t=3$) such that $f_i(0) = S_i$.
    $$ f_i(x) = S_i + a_1 x + a_2 x^2 + \dots + a_{t-1} x^{t-1} $$
    Where $a_k$ are random coefficients in $GF(2^8)$.
2.  Evaluate $f_i(x)$ at $x = 1, 2, \dots, 5$ (Total fragments).

### 4.3 Fragment Structure
Each stored fragment consists of 33 bytes:
*   Byte 0: $x$ coordinate (Share Index, $1 \dots 5$).
*   Bytes 1-32: $y$ coordinates (Evaluation of polynomial for each byte of the hash).

### 4.4 Obfuscation
Raw Shamir shares have statistical patterns (e.g., $x$ coordinate is fixed). To blend into the high-entropy envelope, fragments are encrypted:

$$
C_{frag} = \text{AES-CTR}(K_{frag}, \text{Counter}=I_{block}, \text{Plaintext}=\text{Fragment})
$$

Using $I_{block}$ as the IV ensures that the same fragment encrypted in different locations produces different ciphertext.

---

## 5. Block Encryption (AES-GCM)

Data is stored in 4KB blocks.

$$
\text{Block} = \text{IV} \parallel \text{AES-GCM}(K_{enc}, \text{IV}, \text{Payload})
$$

*   **IV**: 12 bytes (Random).
*   **Payload Capacity**: $4096 - 12 (\text{IV}) - 16 (\text{Tag}) - 2 (\text{Len}) = 4066$ bytes.
*   **Header**: 2 bytes (Uint16) indicating effective data length within the block (allows handling files not divisible by block capacity).
*   **Padding**: Random bytes fill the remainder of the block to maintain constant size (4096).
