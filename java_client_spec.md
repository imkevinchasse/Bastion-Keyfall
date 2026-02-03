# Keyfall Inspect: Java Client Specification

## 1. Product Definition
**Name**: Keyfall Inspect (Java Edition)
**Role**: The "Reference Receiver" for the Bastion Ecosystem.
**Core Principle**: "Possession is not Recognition." The client never asks "What file format is this?". It asks "Does my key unlock anything in this noise?"

## 2. Technical Stack
*   **Runtime**: Java 17+ (LTS).
*   **GUI Framework**: Swing (Zero-dependency, native look).
*   **Crypto Provider**: Bouncy Castle (BC) - Required for Argon2id, Ed25519, Poly1305.
*   **JSON Parser**: Gson.
*   **HTML Parser**: Jsoup.
*   **Concurrency**: `SwingWorker`.

---

## 3. Data Ingestion Pipeline (The Funnel)

The client must accept diverse inputs but normalize them into a single data structure before inspection.

### 3.1 Fetch Phase (Blind)
*   **Protocol**: HTTP GET (if URL) or File Read (if local).
*   **Constraint**: No custom headers, no cookies, no auth, no redirects beyond standard HTTP.
*   **Output**: `byte[] response`. The client makes no assumptions about the content type at this stage.

### 3.2 Normalization Phase (The Filter)
The client attempts to extract potential envelopes from the raw response using a strict waterfall approach.

1.  **ZIP Detection** (Magic bytes `PK\03\04`)
    *   **Action**: Unzip in memory.
    *   **Extraction**: Iterate every entry. Treat each entry as a potential artifact.
    *   **Result**: Add entry bytes to `candidateBlobs`.

2.  **HTML Detection** (Heuristic: Starts with `<` or contains `<!DOCTYPE html>`)
    *   **Action**: Parse DOM using Jsoup.
    *   **Extraction**: Select only `<kf>` tags. Ignore `<meta>`, scripts, body text.
    *   **Decoding**: Decode inner text (Base64 or Base85) into raw bytes.
    *   **Result**: Add decoded bytes to `candidateBlobs`.

3.  **Fallback**
    *   **Action**: Treat the entire `response` as a single candidate.
    *   **Result**: Add `response` to `candidateBlobs`.

**Final Output**: `List<byte[]> candidateBlobs` (Anonymous byte arrays).

---

## 4. Internal Pipeline (Critical) & Recognition Phase

### 4.1 Recognition (Scan)
For each `candidateBlob` in `candidateBlobs`:
1.  **Derive Keys Locally**: Argon2id(passphrase) -> HKDF -> `K_rec`, `K_enc`, `K_frag`.
2.  **Compute Geometry**: Calculate `AnchorIndex` and `FragmentIndices` (PRF).
3.  **Attempt Extraction**:
    *   Extract fragments.
    *   AES-CTR decrypt.
    *   Shamir reconstruction (3-of-5).
4.  **Decision**:
    *   ❌ **Tag Mismatch**: Discard silently.
    *   ✅ **Tag Match**: Recognized artifact.
    *   **Constraint**: No partial success. No hints. No errors surfaced to user.

### 4.2 Reconstruction Phase
For each recognized artifact:
1.  **Decrypt**: Anchor metadata and payload blocks (AES-GCM).
2.  **Verify**: AES-GCM integrity check.
3.  **Attest (Optional)**: Verify Ed25519 signature if present.
4.  **Output**: `RecoveredFile` object (Filename, Size, Verified Boolean).

---

## 5. High-Level GUI Layout

The Main Window is Single-Purpose and Minimal.

```text
+--------------------------------------------------+
|  Bastion Keyfall Inspect                         |
+--------------------------------------------------+
|  Source URL                                      |
|  [ https://example.com/drop/page.html ] [Fetch]  |
|                                                  |
|  Passphrase                                      |
|  [ *********************** ]                     |
|                                                  |
|  [ Inspect ]                                     |
|                                                  |
|  Status: Idle                                    |
|                                                  |
|  ────────────────────────────────────────────   |
|  Recognized Artifacts                            |
|  • doctrine.pdf (Verified)   [Save] [Details]    |
|  • image.png (Unverified)    [Save] [Details]    |
|                                                  |
+--------------------------------------------------+
```

---

## 6. User Interaction Flow (Exact)

### Step 1: User Inputs URL
*   URL can point to `.keyfall`, `.html`, `.txt`, or random blob.

### Step 2: User Inputs Passphrase
*   **Required**. No default. Never cached.

### Step 3: User Clicks Inspect
1.  **Lock UI**.
2.  **Fetch & Normalize**.
3.  **Derive & Scan**.
4.  **Reconstruct**.
5.  **Report**.
6.  **Unlock UI**.

---

## 7. GUI Update on Success
Recognized artifacts appear in list.
*   **Buttons per artifact**: `[Save As...]`, `[View Details]`.
*   **Constraint**: No auto-open.

---

## 8. Failure Behavior (Very Important)
If nothing recognizes (results list is empty):
*   **Status updates to**: `Status: No recognizable artifacts found`
*   **No warnings**.
*   **No red text**.
*   **No “wrong password” hints**.

This preserves plausible deniability. The user cannot distinguish between "Wrong Password" and "File contains only noise/decoys".

---

## 9. Key Safety Rules (Hard Constraints)
The Java client **MUST NEVER**:
*   Read passphrases from DOM, comments, JSON, or query params.
*   Parse `<meta>` or `<script>` tags for keys.
*   Accept keys from the network.
*   Cache derived keys (must stay in volatile memory).
*   Log crypto state.

**The only accepted secret is the User-Typed Passphrase.**
