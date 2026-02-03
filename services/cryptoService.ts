import { arrayBufferToBase64, base64ToArrayBuffer, randomBytes, createSeededRandom, shuffleArray } from '../utils';
import { BesMetadata, BesAttestation } from '../types';
import { split, combine } from './shamir';
import { argon2id } from 'hash-wasm';

// --- BES-001: ENVELOPE STRUCTURE ---
const KEY_LENGTH = 256;
const BLOCK_SIZE = 4096;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const LEN_HEADER = 2;

// BES-004 Req: Argon2id Memory-Hard Key Derivation
const ARGON_MEMORY = 65536; // 64MB Memory hardness
const ARGON_ITERATIONS = 10;
const ARGON_PARALLELISM = 1;
const ARGON_HASH_LEN = 32;

// --- BES-002: RECOGNITION & SHARDING ---
const RECOGNITION_FRAGMENTS = 5;
const RECOGNITION_THRESHOLD = 3;
const FRAGMENT_LENGTH = 33;

// Standard Envelope Size: 8MB
const STANDARD_ENVELOPE_SIZE = 8 * 1024 * 1024;

// Capacity calculations
const PLAINTEXT_CAPACITY = BLOCK_SIZE - IV_LENGTH - TAG_LENGTH;
const MAX_DATA_PER_BLOCK = PLAINTEXT_CAPACITY - LEN_HEADER;

const TOTAL_BLOCKS = STANDARD_ENVELOPE_SIZE / BLOCK_SIZE;
const RESERVED_BLOCKS = Math.floor(TOTAL_BLOCKS * 0.1) + 1;
const AVAILABLE_DATA_BLOCKS = TOTAL_BLOCKS - RESERVED_BLOCKS;
const MAX_PAYLOAD_PER_ENVELOPE = AVAILABLE_DATA_BLOCKS * MAX_DATA_PER_BLOCK;

export class CryptoService {
  
  static async deriveRootKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
    const keyMaterial = await argon2id({
      password,
      salt,
      parallelism: ARGON_PARALLELISM,
      iterations: ARGON_ITERATIONS,
      memorySize: ARGON_MEMORY,
      hashLength: ARGON_HASH_LEN,
      outputType: 'binary'
    });

    return window.crypto.subtle.importKey(
      "raw",
      keyMaterial,
      "HKDF",
      false,
      ["deriveKey", "deriveBits"]
    );
  }

  static async deriveSubKeys(rootKey: CryptoKey): Promise<{ recognitionKey: CryptoKey, encryptionKey: CryptoKey, fragmentKey: CryptoKey }> {
    const recognitionKey = await window.crypto.subtle.deriveKey(
      { name: "HKDF", salt: new TextEncoder().encode("BastionRecognition"), info: new TextEncoder().encode("BES-004-REC"), hash: "SHA-256" },
      rootKey, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign", "verify"]
    );

    const encryptionKey = await window.crypto.subtle.deriveKey(
      { name: "HKDF", salt: new TextEncoder().encode("BastionEncryption"), info: new TextEncoder().encode("BES-004-ENC"), hash: "SHA-256" },
      rootKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );

    const fragmentKey = await window.crypto.subtle.deriveKey(
      { name: "HKDF", salt: new TextEncoder().encode("BastionFragments"), info: new TextEncoder().encode("BES-004-FRAG"), hash: "SHA-256" },
      rootKey, { name: "AES-CTR", length: 256 }, false, ["encrypt", "decrypt"]
    );

    return { recognitionKey, encryptionKey, fragmentKey };
  }

  static async generateIdentityKeyPair(): Promise<CryptoKeyPair> {
    const keyPair = await window.crypto.subtle.generateKey(
      { name: "Ed25519" }, true, ["sign", "verify"]
    );
    return keyPair as CryptoKeyPair;
  }

  static async exportPublicKey(key: CryptoKey): Promise<string> {
    const exported = await window.crypto.subtle.exportKey("spki", key);
    return arrayBufferToBase64(exported);
  }

  static async digest(data: Uint8Array): Promise<string> {
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
    return arrayBufferToBase64(hashBuffer);
  }

  private static async calculateAnchorIndex(recognitionKey: CryptoKey, totalSize: number, blockCount: number): Promise<number> {
    const sizeBuffer = new ArrayBuffer(4);
    new DataView(sizeBuffer).setUint32(0, totalSize, true); 
    const sig = await window.crypto.subtle.sign("HMAC", recognitionKey, sizeBuffer);
    const rand = new DataView(sig).getUint32(0, true);
    return rand % blockCount;
  }

  private static async calculateRecognitionIndices(recognitionKey: CryptoKey, totalBlocks: number, anchorIndex: number): Promise<number[]> {
    const indices: number[] = [];
    for(let i=0; i<RECOGNITION_FRAGMENTS; i++) {
      const buffer = new ArrayBuffer(8);
      const view = new DataView(buffer);
      view.setUint32(0, totalBlocks, true);
      view.setUint32(4, i, true);

      const sig = await window.crypto.subtle.sign("HMAC", recognitionKey, buffer);
      let idx = new DataView(sig).getUint32(0, true) % totalBlocks;
      
      let attempts = 0;
      while ((idx === anchorIndex || indices.includes(idx)) && attempts < totalBlocks) {
        idx = (idx + 1) % totalBlocks;
        attempts++;
      }
      indices.push(idx);
    }
    return indices;
  }

  private static async generateRecognitionTag(recognitionKey: CryptoKey): Promise<string> {
    const sig = await window.crypto.subtle.sign("HMAC", recognitionKey, new TextEncoder().encode("BES-004-TAG"));
    return arrayBufferToBase64(sig);
  }

  // --- FAST DETERMINISTIC NOISE (AES-CTR) ---
  // Generates 4KB of noise for a specific block index.
  // IV = Hash(StreamID + PartIndex + BlockIndex + "NOISE") -> First 16 bytes
  private static async generateBlockNoise(key: CryptoKey, streamId: string, partIndex: number, blockIndex: number): Promise<Uint8Array> {
    const context = `${streamId}:${partIndex}:${blockIndex}:NOISE`;
    const ivHash = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(context));
    const iv = new Uint8Array(ivHash).slice(0, 16);

    const emptyBuffer = new Uint8Array(BLOCK_SIZE);
    // Encrypting 0s with AES-CTR produces the keystream (pure noise)
    const noise = await window.crypto.subtle.encrypt(
        { name: "AES-CTR", counter: iv, length: 64 },
        key,
        emptyBuffer
    );
    return new Uint8Array(noise);
  }

  // Optimized for Decoys: Generates full 8MB envelope using a single continuous CTR stream
  // This is faster than 2048 individual block calls for pure noise
  private static async generateContinuousNoise(key: CryptoKey, streamId: string): Promise<Uint8Array> {
      const context = `${streamId}:DECOY`;
      const ivHash = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(context));
      const iv = new Uint8Array(ivHash).slice(0, 16);
      
      const emptyBuffer = new Uint8Array(STANDARD_ENVELOPE_SIZE);
      const noise = await window.crypto.subtle.encrypt(
          { name: "AES-CTR", counter: iv, length: 64 },
          key,
          emptyBuffer
      );
      return new Uint8Array(noise);
  }

  private static async processFragment(data: Uint8Array, key: CryptoKey, blockIndex: number, mode: 'encrypt' | 'decrypt'): Promise<Uint8Array> {
    const ivBuffer = new ArrayBuffer(16);
    new DataView(ivBuffer).setUint32(0, blockIndex, true);
    const ivHash = await window.crypto.subtle.digest('SHA-256', ivBuffer);
    const iv = new Uint8Array(ivHash).slice(0, 16);

    const result = await window.crypto.subtle[mode](
        { name: "AES-CTR", counter: iv, length: 64 }, key, data
    );
    return new Uint8Array(result);
  }

  private static async encryptBlock(data: ArrayBuffer, key: CryptoKey): Promise<Uint8Array> {
    const plaintext = new Uint8Array(PLAINTEXT_CAPACITY);
    // Fill padding with fast random bytes (small enough for randomBytes)
    plaintext.set(randomBytes(PLAINTEXT_CAPACITY)); 
    
    const view = new DataView(plaintext.buffer);
    view.setUint16(0, data.byteLength, true);
    plaintext.set(new Uint8Array(data), LEN_HEADER);

    const iv = randomBytes(IV_LENGTH);
    const ciphertextBuffer = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv }, key, plaintext
    );

    const block = new Uint8Array(BLOCK_SIZE);
    block.set(iv, 0);
    block.set(new Uint8Array(ciphertextBuffer), IV_LENGTH);

    return block;
  }

  private static async decryptBlock(block: Uint8Array, key: CryptoKey): Promise<Uint8Array | null> {
    if (block.byteLength !== BLOCK_SIZE) return null;
    try {
      const iv = block.slice(0, IV_LENGTH);
      const ciphertext = block.slice(IV_LENGTH);
      const plaintextBuffer = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv }, key, ciphertext
      );
      const plaintext = new Uint8Array(plaintextBuffer);
      const dataLen = new DataView(plaintext.buffer).getUint16(0, true);
      if (dataLen > MAX_DATA_PER_BLOCK) return null;
      return plaintext.slice(LEN_HEADER, LEN_HEADER + dataLen);
    } catch (e) { return null; }
  }

  private static generateLayout(seed: number, numChunks: number, reservedIndices: number[], totalBlocks: number): number[] {
    const pool: number[] = [];
    const reservedSet = new Set(reservedIndices);
    for(let i=0; i<totalBlocks; i++) {
        if(!reservedSet.has(i)) pool.push(i);
    }
    const rng = createSeededRandom(seed);
    const shuffled = shuffleArray(pool, rng);
    return shuffled.slice(0, numChunks);
  }

  static async *forgeArtifacts(
    file: File,
    recognitionKey: CryptoKey,
    encryptionKey: CryptoKey,
    fragmentKey: CryptoKey,
    identityKey?: CryptoKeyPair,
    simulateDecoyAttestation?: boolean
  ): AsyncGenerator<{ envelope: Uint8Array, part: number, total: number }> {
    
    const streamId = crypto.randomUUID();
    const totalSize = file.size;
    const totalParts = Math.ceil(totalSize / MAX_PAYLOAD_PER_ENVELOPE) || 1;
    let identityPubStr = "";
    if (identityKey) identityPubStr = await this.exportPublicKey(identityKey.publicKey);

    for (let i = 0; i < totalParts; i++) {
      const start = i * MAX_PAYLOAD_PER_ENVELOPE;
      const end = Math.min(start + MAX_PAYLOAD_PER_ENVELOPE, totalSize);
      const fileSlice = file.slice(start, end);
      const partDataBuffer = await fileSlice.arrayBuffer();
      const partData = new Uint8Array(partDataBuffer);

      let attestation: BesAttestation | undefined;
      const timestamp = Date.now();
      const payloadHash = await this.digest(partData);
      
      if (identityKey) {
          const signableData = new TextEncoder().encode(`BES-ATT-V1|${file.type}|${payloadHash}|${timestamp}|${streamId}|${i}`);
          const signatureBuf = await window.crypto.subtle.sign({ name: "Ed25519" }, identityKey.privateKey, signableData);
          attestation = { version: 1, fileType: file.type, publicKey: identityPubStr, signature: arrayBufferToBase64(signatureBuf), payloadHash, timestamp, decoy: arrayBufferToBase64(randomBytes(32)) };
      }

      const recognitionTag = await this.generateRecognitionTag(recognitionKey);
      const recognitionTagBytes = new Uint8Array(base64ToArrayBuffer(recognitionTag));
      const sharesHex = split(recognitionTagBytes, RECOGNITION_FRAGMENTS, RECOGNITION_THRESHOLD);
      
      const meta: Omit<BesMetadata, 'layoutSeed'> = {
        filename: file.name, mimeType: file.type, size: partData.byteLength, timestamp, streamId, partIndex: i, totalParts, originalSize: totalSize, attestation, recognitionTag
      };

      const envelope = new Uint8Array(STANDARD_ENVELOPE_SIZE);
      const totalBlocks = envelope.length / BLOCK_SIZE;
      
      // 1. Calculate Layout
      const anchorIndex = await this.calculateAnchorIndex(recognitionKey, STANDARD_ENVELOPE_SIZE, totalBlocks);
      const recognitionIndices = await this.calculateRecognitionIndices(recognitionKey, totalBlocks, anchorIndex);
      const seedBytes = randomBytes(4);
      const layoutSeed = new DataView(seedBytes.buffer).getUint32(0, true);
      const reserved = [anchorIndex, ...recognitionIndices];
      const layout = this.generateLayout(layoutSeed, Math.ceil(partData.byteLength / MAX_DATA_PER_BLOCK), reserved, totalBlocks);

      // 2. Prepare Data Blocks (In Memory Map)
      const numChunks = Math.ceil(partData.byteLength / MAX_DATA_PER_BLOCK);
      const blockMap = new Map<number, Uint8Array>();

      // Encrypt Payload Blocks
      for (let k = 0; k < numChunks; k++) {
        const cs = k * MAX_DATA_PER_BLOCK;
        const ce = Math.min(cs + MAX_DATA_PER_BLOCK, partData.byteLength);
        const chunk = partData.slice(cs, ce);
        const blockData = await this.encryptBlock(chunk, encryptionKey);
        blockMap.set(layout[k], blockData);
      }

      // Encrypt Metadata Block
      const finalMeta: BesMetadata = { ...meta, layoutSeed };
      const metaBuffer = new TextEncoder().encode(JSON.stringify(finalMeta));
      const anchorBlockData = await this.encryptBlock(metaBuffer, encryptionKey);
      blockMap.set(anchorIndex, anchorBlockData);

      // 3. Assemble Envelope (Stream Blocks)
      // Iterate 0..N: Write Payload/Meta OR Generate Noise on the fly.
      for (let b = 0; b < totalBlocks; b++) {
          const offset = b * BLOCK_SIZE;
          if (blockMap.has(b)) {
              envelope.set(blockMap.get(b)!, offset);
          } else {
              // Generate Noise Block (Deterministically)
              // Only generate noise where needed. Saves CPU/Memory bandwidth.
              const noise = await this.generateBlockNoise(fragmentKey, streamId, i, b);
              envelope.set(noise, offset);
          }
      }

      // 4. Embed Recognition Fragments
      // These overwrite the start of specific blocks.
      for (let k = 0; k < RECOGNITION_FRAGMENTS; k++) {
          const blockIdx = recognitionIndices[k];
          const offset = blockIdx * BLOCK_SIZE;
          const hex = sharesHex[k];
          const shareBytes = new Uint8Array(hex.length / 2);
          for (let b = 0; b < hex.length; b += 2) shareBytes[b / 2] = parseInt(hex.substring(b, b + 2), 16);
          const encryptedShare = await this.processFragment(shareBytes, fragmentKey, blockIdx, 'encrypt');
          envelope.set(encryptedShare, offset);
      }

      yield { envelope, part: i + 1, total: totalParts };
    }
  }

  static async forgeDecoy(fragmentKey: CryptoKey): Promise<Uint8Array> {
      // Decoys use Continuous Noise generation (Fastest)
      return this.generateContinuousNoise(fragmentKey, crypto.randomUUID());
  }
  
  static async forgeDecoyAsync(fragmentKey: CryptoKey): Promise<Uint8Array> {
      return new Promise((resolve) => {
          setTimeout(async () => {
              resolve(await this.forgeDecoy(fragmentKey));
          }, 0);
      });
  }

  // ... inspectEnvelope remains unchanged ...
  static async inspectEnvelope(
    buffer: ArrayBuffer,
    recognitionKey: CryptoKey,
    encryptionKey: CryptoKey,
    fragmentKey: CryptoKey
  ): Promise<{ metadata: BesMetadata, data: Uint8Array, trustStatus: 'verified' | 'anonymous' | 'invalid', contentHash: string, signerPublicKey?: string } | null> {
    
    const totalBlocks = Math.floor(buffer.byteLength / BLOCK_SIZE);
    if (totalBlocks < 10) return null;
    const effectiveSize = totalBlocks * BLOCK_SIZE;
    const carrierView = new Uint8Array(buffer, 0, effectiveSize);

    const anchorIndex = await this.calculateAnchorIndex(recognitionKey, effectiveSize, totalBlocks);
    const recognitionIndices = await this.calculateRecognitionIndices(recognitionKey, totalBlocks, anchorIndex);

    const recoveredSharesHex: string[] = [];
    for (let k = 0; k < RECOGNITION_FRAGMENTS; k++) {
        const blockIdx = recognitionIndices[k];
        const offset = blockIdx * BLOCK_SIZE;
        const fragmentEncrypted = carrierView.slice(offset, offset + FRAGMENT_LENGTH);
        try {
            const fragmentDecrypted = await this.processFragment(fragmentEncrypted, fragmentKey, blockIdx, 'decrypt');
            const hex = Array.from(fragmentDecrypted).map(b => b.toString(16).padStart(2, '0')).join('');
            recoveredSharesHex.push(hex);
        } catch (e) { continue; }
    }

    let reconstructedTag = "";
    const expectedTag = await this.generateRecognitionTag(recognitionKey);
    try {
        const combinedBytes = combine(recoveredSharesHex);
        reconstructedTag = arrayBufferToBase64(combinedBytes.buffer);
    } catch (e) { return null; }

    if (reconstructedTag !== expectedTag) return null;

    const anchorBlock = carrierView.slice(anchorIndex * BLOCK_SIZE, (anchorIndex + 1) * BLOCK_SIZE);
    const decryptedMetaBytes = await this.decryptBlock(anchorBlock, encryptionKey);
    if (!decryptedMetaBytes) return null; 

    try {
      const metadata: BesMetadata = JSON.parse(new TextDecoder().decode(decryptedMetaBytes));
      if (metadata.recognitionTag !== expectedTag) return null;

      const numChunks = Math.ceil(metadata.size / MAX_DATA_PER_BLOCK);
      const reserved = [anchorIndex, ...recognitionIndices];
      const layout = this.generateLayout(metadata.layoutSeed, numChunks, reserved, totalBlocks);

      const fileBuffer = new Uint8Array(metadata.size);
      let cursor = 0;

      for (const blockIndex of layout) {
        if (blockIndex >= totalBlocks) throw new Error("Invalid block index");
        const block = carrierView.slice(blockIndex * BLOCK_SIZE, (blockIndex + 1) * BLOCK_SIZE);
        const chunkData = await this.decryptBlock(block, encryptionKey);
        if (!chunkData) throw new Error("Data chunk corruption");
        fileBuffer.set(chunkData, cursor);
        cursor += chunkData.length;
      }

      let trustStatus: 'verified' | 'anonymous' | 'invalid' = 'anonymous';
      const contentHash = await this.digest(fileBuffer);
      let signerPublicKey: string | undefined;

      if (metadata.attestation) {
          try {
              const { publicKey, signature, payloadHash, timestamp, version, fileType } = metadata.attestation;
              signerPublicKey = publicKey;
              if (fileType !== metadata.mimeType || payloadHash !== contentHash) trustStatus = 'invalid';
              else {
                  const pubKey = await window.crypto.subtle.importKey("spki", base64ToArrayBuffer(publicKey), { name: "Ed25519" }, true, ["verify"]);
                  const signableData = new TextEncoder().encode(`BES-ATT-V${version}|${fileType}|${payloadHash}|${timestamp}|${metadata.streamId}|${metadata.partIndex}`);
                  const isValid = await window.crypto.subtle.verify({ name: "Ed25519" }, pubKey, base64ToArrayBuffer(signature), signableData);
                  trustStatus = isValid ? 'verified' : 'invalid';
              }
          } catch (e) { trustStatus = 'invalid'; }
      }
      return { metadata, data: fileBuffer, trustStatus, contentHash, signerPublicKey };
    } catch (e) { return null; }
  }
}
