
export interface BastionSession {
  rootKey: CryptoKey;
  recognitionKey: CryptoKey;
  encryptionKey: CryptoKey;
  fragmentKey: CryptoKey; // Key for encrypting recognition fragments (BES-004)
  identityKey: CryptoKeyPair; // Signing Identity
  sessionId: string;
}

export interface BesAttestation {
  version: number; // 1
  fileType: string; // MIME type or custom claim
  publicKey: string; // Base64 SPKI Public Key
  signature: string; // Base64 Signature
  payloadHash: string; // SHA-256 of the payload
  timestamp: number;
  decoy?: string; // Random padding for plausible deniability
}

export interface BesMetadata {
  filename: string;
  mimeType: string;
  size: number; // Size of this specific part payload
  timestamp: number;
  layoutSeed: number; // Seed to deterministically regenerate the block layout
  recognitionTag: string; // HMAC tag (BES-004) to verify file is a valid artifact
  
  // Stream Fields (Phase 3)
  streamId: string; // UUID connecting parts
  partIndex: number; // 0-based index
  totalParts: number; // Total envelopes in stream
  originalSize: number; // Total size of original file
  
  // Phase 5: Attestation
  attestation?: BesAttestation;
}

export enum AppView {
  ACCESS,
  FORGE,
  INSPECT
}

export interface InspectResult {
  status: 'success' | 'failed' | 'partial';
  metadata?: BesMetadata;
  data?: Uint8Array;
  trustStatus?: 'verified' | 'anonymous' | 'invalid' | 'untrusted';
  contentHash?: string;
  signerPublicKey?: string;
}
