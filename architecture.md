# Bastion Keyfall System Architecture

## 1. System Overview

Bastion Keyfall is a **Zero-Knowledge Artifact Envelope Generator** designed to facilitate secure, offline, and plausible-deniable file exchange. Unlike traditional encryption tools which produce recognizable encrypted files (e.g., `.gpg`, `.enc`), Keyfall produces "Artifacts" (BES-004 Envelopes) that are statistically indistinguishable from random noise or decoy data.

The core architectural philosophy is the **Separation of Possession and Recognition**. Holding a file does not guarantee the ability to recognize it as valid data. Recognition requires a specific cryptographic key derived from a shared high-entropy passphrase.

### 1.1 Core Components

1.  **Vault (Access Terminal)**:
    *   Responsible for converting a user passphrase into a volatile cryptographic session.
    *   Derives Root Keys and Sub-keys in memory.
    *   **Invariant**: Keys never leave the browser memory and are never persisted to disk or local storage.

2.  **Forge (Generator)**:
    *   Ingests user files.
    *   Generates "Envelopes" (Encrypted containers).
    *   Injects "Decoys" (Fake envelopes with random data).
    *   Outputs a `.keyfall` package (Zip) or raw binary streams.

3.  **Inspect (Receiver)**:
    *   Ingests arbitrary data streams (files).
    *   Scans for "Recognition Fragments" using the session keys.
    *   Filters out decoys and noise.
    *   Reconstructs and verifies legitimate artifacts.

---

## 2. Protocol Specifications

The system is built upon four layered internal protocols:

### BES-001: The High-Entropy Envelope
**Goal**: Create a standardized container that looks like random noise.
*   **Structure**: The file is divided into fixed-size **4KB (4096 byte)** blocks.
*   **Padding**: Files are padded to align with block boundaries.
*   **Indistinguishability**: Every block is encrypted. Metadata is encrypted. There are no cleartext headers, magic bytes, or file signatures. To an observer without the key, the file has maximum entropy.

### BES-002: Fragmented Recognition
**Goal**: Allow authorized clients to identify the file without decrypting the whole stream.
*   **Mechanism**: A "Recognition Tag" (HMAC) is split into $N$ fragments using **Shamir's Secret Sharing**.
*   **Distribution**: These fragments are encrypted and scattered across the envelope at deterministic indices calculated via a Pseudo-Random Function (PRF).
*   **Workflow**:
    1.  Client calculates expected fragment locations.
    2.  Client attempts to decrypt bytes at those locations.
    3.  Client attempts to reconstruct the secret (Tag).
    4.  If the reconstructed Tag matches the expected Tag, the file is "Recognized".

### BES-003: Trust Signaling
**Goal**: Cryptographic proof of origin and integrity.
*   **Identity**: Each session generates an ephemeral **Ed25519** key pair.
*   **Attestation**: A signed metadata packet is embedded inside the encrypted envelope.
*   **Verification**: The Receiver verifies the signature against a "Trusted Keyring" (manually imported fingerprints).

### BES-004: Carrier Agnosticism
**Goal**: The ability to embed artifacts within other streams.
*   **Logic**: The system does not rely on file extensions. It treats inputs as raw byte streams.
*   **Geometry**: It calculates "effective geometry" based on block size multiples, ignoring trailing bytes (e.g., PNG footers).

---

## 3. Data Flow

### 3.1 Encryption Flow (Forge)
1.  **Input**: Raw File + Passphrase.
2.  **Key Derivation**: Argon2id -> Root Key -> HKDF -> {Recognition, Encryption, Fragment Keys}.
3.  **Segmentation**: File split into chunks.
4.  **Layout Calculation**:
    *   Use PRF (HMAC) to select a random "Anchor Block" index.
    *   Use PRF to select $N$ "Recognition Block" indices.
    *   Use PRF (Seeded Shuffle) to distribute payload chunks into remaining blocks.
5.  **Encryption**:
    *   Payload chunks -> AES-GCM.
    *   Metadata -> AES-GCM (placed at Anchor).
    *   Recognition Fragments -> AES-CTR (overwriting start of Recognition Blocks).
6.  **Output**: Uniform binary blob.

### 3.2 Decryption Flow (Inspect)
1.  **Input**: Arbitrary Binary Blob + Passphrase.
2.  **Key Derivation**: Same as Encryption.
3.  **Scanning**:
    *   Calculate expected fragment indices based on blob size.
    *   Extract and decrypt potential fragments.
    *   Combine shares.
4.  **Decision**:
    *   If combined secret != Expected Tag: **Ignore** (Treat as Decoy/Noise).
    *   If combined secret == Expected Tag: **Proceed**.
5.  **Reconstruction**:
    *   Decrypt Anchor Block to get Metadata (Map).
    *   Decrypt Payload Blocks based on Layout Map.
    *   Reassemble File.
6.  **Verification**: Check Ed25519 signature if present.

---

## 4. Threat Model

### 4.1 Assumptions
*   **Compromised Transport**: The adversary can capture all files exchanged between Alice and Bob.
*   **Compromised Endpoint**: The adversary may seize the physical device *after* the session is closed.
*   **Brute Force Capable**: The adversary has significant GPU resources.

### 4.2 Defenses
*   **Traffic Analysis**: Mitigated by **Decoys**. The generator produces multiple files (1 real, $N$ fake) of similar size/entropy. The adversary cannot distinguish them without the key.
*   **Forensics**: Mitigated by **In-Memory Only** keys. Closing the tab wipes the keys. No artifacts are written to `localStorage` or `IndexedDB`.
*   **Brute Force**: Mitigated by **Argon2id** (Memory-hard). Deriving a single key attempt requires ~64MB RAM and significant CPU time, making parallel ASIC cracking prohibitively expensive.
*   **Known Plaintext Attacks**: Mitigated by **AES-GCM**. All blocks are authenticated.

---

## 5. Web Hosting Specification (BES-005 Draft)

This section details the abstraction for hosting Keyfall artifacts within HTML structures, primarily for future Java/Mobile client implementations.

### 5.1 The Abstraction
The DOM (Document Object Model) is treated strictly as a **Carrier**.
*   HTML is viewed as a byte stream containing embedded artifact envelopes.
*   **Opaque Design**: The DOM must not reveal filenames, MIME types, or structural metadata.
*   **No Semantics**: To an observer or web crawler, the content must appear as random encoded noise.

### 5.2 DOM Tag Design
The specification reserves the `<kf>` custom tag for embedding envelope data.

```html
<kf data-v="1">
  [Base64 / Base85 Encoded Data]
</kf>
```

*   `data-v`: Protocol version integer.
*   **Content**: The inner text must be the raw byte stream of a BES-004 envelope (or decoy), encoded in Base64 (standard) or Base85 (for efficiency).
*   **Attributes**: No other attributes (like `filename`, `id`) are permitted.

### 5.3 Hosting Strategy
A valid Keyfall-hosted page may contain multiple `<kf>` tags.
*   **Decoys**: Hosts should include multiple decoy `<kf>` tags alongside real content.
*   **Ordering**: The order of tags is meaningless.
*   **Indistinguishability**: Real and Decoy tags must use the same encoding and approximate length.

### 5.4 Client Implementation Rules (Java/Native)
1.  **Fetch & Parse**: The client fetches the URL and parses the DOM.
2.  **Extraction**: Extract all `<kf>` inner text.
3.  **Decoding**: Decode the Base64/Base85 text into raw byte arrays.
4.  **Inspection**: Feed each byte array into the standard **Inspect** (BES-002) pipeline.
5.  **Validation**:
    *   If `Recognition Tag` is reconstructed $\rightarrow$ Valid Artifact.
    *   If `Recognition Tag` fails $\rightarrow$ Discard silently (Treat as Noise).

### 5.5 Security Mandates
*   **No In-Band Keys**: Clients **MUST NEVER** parse the DOM for passphrases or keys (e.g., in `<meta>` tags, JSON blobs, or comments). Recognition keys must be derived externally (via User Input).
*   **Source Agnosticism**: A `.keyfall` file and a `<kf>` tag are cryptographically equivalent. The client must normalize both to raw byte streams before processing.
*   **Zero Trust**: The presence of a `<kf>` tag implies no validity. All tags are assumed to be noise until proven otherwise by the private key.
