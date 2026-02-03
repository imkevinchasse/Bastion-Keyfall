package com.bastion;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.Security;
import java.util.*;

/**
 * BES Protocol Implementation.
 * Includes BES-001 (Envelope), BES-002 (Recognition), BES-004 (Carrier Agnosticism).
 */
public class CryptoService {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final int KEY_LENGTH = 32; // 256 bits
    private static final int BLOCK_SIZE = 4096;
    private static final int IV_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int LEN_HEADER = 2;
    
    private static final int ARGON_MEMORY = 65536;
    private static final int ARGON_ITERATIONS = 10;
    private static final int ARGON_PARALLELISM = 1;
    private static final byte[] FIXED_SALT = "BASTION_PROTOCOL_V1_SALT".getBytes(StandardCharsets.UTF_8);

    private static final int RECOGNITION_FRAGMENTS = 5;
    private static final int RECOGNITION_THRESHOLD = 3;
    private static final int FRAGMENT_LENGTH = 33;
    
    public static final int STANDARD_ENVELOPE_SIZE = 8 * 1024 * 1024; // 8MB
    private static final int MAX_DATA_PER_BLOCK = BLOCK_SIZE - IV_LENGTH - TAG_LENGTH - LEN_HEADER;

    private static final SecureRandom random = new SecureRandom();

    public static class Keys {
        public byte[] recognitionKey;
        public byte[] encryptionKey;
        public byte[] fragmentKey;
    }

    public static class Metadata {
        public String filename;
        public String mimeType;
        public long size;
        public long timestamp;
        public long layoutSeed;
        public String streamId;
        public int partIndex;
        public int totalParts;
        public long originalSize;
        public String recognitionTag;
        public Attestation attestation;
    }

    public static class Attestation {
        public String publicKey; // Base64
        public String signature; // Base64
    }
    
    public static class RecognizedArtifact {
        public String filename;
        public byte[] data;
        public boolean verified;
        public String trustStatus; // "verified", "anonymous", "invalid"
    }

    public static class GeneratedEnvelope {
        public byte[] data;
        public int partIndex;
        public int totalParts;
    }

    // --- KEY DERIVATION ---

    public static byte[] deriveRootKey(char[] password) {
        Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(ARGON_ITERATIONS)
                .withMemoryAsKB(ARGON_MEMORY)
                .withParallelism(ARGON_PARALLELISM)
                .withSalt(FIXED_SALT);

        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(builder.build());

        byte[] result = new byte[KEY_LENGTH];
        byte[] pwdBytes = new String(password).getBytes(StandardCharsets.UTF_8);
        gen.generateBytes(pwdBytes, result);
        return result;
    }

    public static Keys deriveSubKeys(byte[] rootKey) {
        Keys keys = new Keys();
        keys.recognitionKey = hkdf(rootKey, "BastionRecognition", "BES-004-REC");
        keys.encryptionKey = hkdf(rootKey, "BastionEncryption", "BES-004-ENC");
        keys.fragmentKey = hkdf(rootKey, "BastionFragments", "BES-004-FRAG");
        return keys;
    }

    private static byte[] hkdf(byte[] ikm, String salt, String info) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(
                ikm, 
                salt.getBytes(StandardCharsets.UTF_8), 
                info.getBytes(StandardCharsets.UTF_8)
        ));
        byte[] okm = new byte[KEY_LENGTH];
        hkdf.generateBytes(okm, 0, KEY_LENGTH);
        return okm;
    }
    
    // --- CALCULATIONS ---
    
    public static long calculateMaxPayloadPerEnvelope() {
        int totalBlocks = STANDARD_ENVELOPE_SIZE / BLOCK_SIZE;
        int reservedBlocks = (int)(totalBlocks * 0.1) + 1;
        int availableBlocks = totalBlocks - reservedBlocks;
        return (long) availableBlocks * MAX_DATA_PER_BLOCK;
    }
    
    public static int calculateTotalParts(long fileSize) {
        long maxPayload = calculateMaxPayloadPerEnvelope();
        int parts = (int) Math.ceil((double) fileSize / maxPayload);
        return parts == 0 ? 1 : parts;
    }

    // --- GENERATION (STREAMING SUPPORT) ---

    /**
     * Generates a 4KB noise block for a specific index using AES-CTR.
     */
    private static byte[] generateBlockNoise(byte[] key, String streamId, int partIndex, int blockIndex) {
        try {
            String context = streamId + ":" + partIndex + ":" + blockIndex + ":NOISE";
            java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
            byte[] ivHash = sha.digest(context.getBytes(StandardCharsets.UTF_8));
            byte[] iv = Arrays.copyOf(ivHash, 16);

            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));

            byte[] noise = new byte[BLOCK_SIZE];
            return cipher.doFinal(noise);
        } catch (Exception e) {
            byte[] noise = new byte[BLOCK_SIZE];
            random.nextBytes(noise);
            return noise;
        }
    }
    
    /**
     * Decoy Generation: Creates a full 8MB envelope using a single CTR stream.
     */
    public static byte[] forgeDecoy(Keys keys) {
        try {
            String context = UUID.randomUUID().toString() + ":DECOY";
            java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
            byte[] ivHash = sha.digest(context.getBytes(StandardCharsets.UTF_8));
            byte[] iv = Arrays.copyOf(ivHash, 16);

            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keys.fragmentKey, "AES"), new IvParameterSpec(iv));

            byte[] envelope = new byte[STANDARD_ENVELOPE_SIZE];
            return cipher.doFinal(envelope);
        } catch (Exception e) {
            byte[] env = new byte[STANDARD_ENVELOPE_SIZE];
            random.nextBytes(env);
            return env;
        }
    }

    public static GeneratedEnvelope createSingleEnvelope(
        byte[] partData, 
        int partIndex, 
        int totalParts, 
        long originalFileSize, 
        String streamId, 
        String filename, 
        Keys keys
    ) throws Exception {
        
        byte[] envelope = new byte[STANDARD_ENVELOPE_SIZE];

        // 1. Metadata
        Metadata meta = new Metadata();
        meta.filename = filename;
        meta.size = partData.length;
        meta.timestamp = System.currentTimeMillis();
        meta.streamId = streamId;
        meta.partIndex = partIndex;
        meta.totalParts = totalParts;
        meta.originalSize = originalFileSize;
        
        // 2. Recognition Tag & Sharing
        String tag = generateRecognitionTag(keys.recognitionKey);
        meta.recognitionTag = tag;
        byte[] tagBytes = Base64.getDecoder().decode(tag);
        List<String> sharesHex = Shamir.split(tagBytes, RECOGNITION_FRAGMENTS, RECOGNITION_THRESHOLD);

        // 3. Calculate Layout
        int totalBlocks = STANDARD_ENVELOPE_SIZE / BLOCK_SIZE;
        int anchorIndex = calculateAnchorIndex(keys.recognitionKey, STANDARD_ENVELOPE_SIZE, totalBlocks);
        List<Integer> recognitionIndices = calculateRecognitionIndices(keys.recognitionKey, totalBlocks, anchorIndex);

        byte[] seedBytes = new byte[4];
        random.nextBytes(seedBytes);
        long layoutSeed = Integer.toUnsignedLong(ByteBuffer.wrap(seedBytes).order(ByteOrder.LITTLE_ENDIAN).getInt());
        meta.layoutSeed = layoutSeed;
        
        List<Integer> reserved = new ArrayList<>();
        reserved.add(anchorIndex);
        reserved.addAll(recognitionIndices);
        
        int numChunks = (int) Math.ceil((double) partData.length / MAX_DATA_PER_BLOCK);
        List<Integer> layout = generateLayout(layoutSeed, numChunks, reserved, totalBlocks);

        // 4. Assemble Envelope Block-by-Block (Stream Blocks)
        // Map block index to content type to allow sequential generation
        int[] blockMap = new int[totalBlocks]; 
        Arrays.fill(blockMap, -1); // -1 = Noise
        
        blockMap[anchorIndex] = -2; // -2 = Anchor
        for(int k=0; k<numChunks; k++) {
            blockMap[layout.get(k)] = k; // >=0 = Chunk Index
        }
        
        // Pre-encrypt Anchor
        String metaJson = new Gson().toJson(meta);
        byte[] encryptedMeta = encryptBlock(metaJson.getBytes(StandardCharsets.UTF_8), keys.encryptionKey);

        for (int b = 0; b < totalBlocks; b++) {
            int offset = b * BLOCK_SIZE;
            int type = blockMap[b];
            
            byte[] blockData;
            
            if (type == -2) {
                // Anchor
                blockData = encryptedMeta;
            } else if (type >= 0) {
                // Payload
                int k = type;
                int cs = k * MAX_DATA_PER_BLOCK;
                int ce = Math.min(cs + MAX_DATA_PER_BLOCK, partData.length);
                byte[] chunk = Arrays.copyOfRange(partData, cs, ce);
                blockData = encryptBlock(chunk, keys.encryptionKey);
            } else {
                // Noise (On Demand)
                blockData = generateBlockNoise(keys.fragmentKey, streamId, partIndex, b);
            }
            
            System.arraycopy(blockData, 0, envelope, offset, BLOCK_SIZE);
        }

        // 5. Encrypt & Place Recognition Fragments
        for (int k = 0; k < RECOGNITION_FRAGMENTS; k++) {
            int blockIdx = recognitionIndices.get(k);
            int offset = blockIdx * BLOCK_SIZE;
            
            String hex = sharesHex.get(k);
            byte[] shareBytes = hexToBytes(hex);
            
            byte[] encryptedShare = processFragment(shareBytes, keys.fragmentKey, blockIdx, Cipher.ENCRYPT_MODE);
            
            System.arraycopy(encryptedShare, 0, envelope, offset, encryptedShare.length);
        }

        GeneratedEnvelope env = new GeneratedEnvelope();
        env.data = envelope;
        env.partIndex = partIndex;
        env.totalParts = totalParts;
        return env;
    }

    // --- RECOGNITION LOGIC ---

    public static RecognizedArtifact inspectEnvelope(byte[] buffer, Keys keys) {
        try {
            int totalBlocks = buffer.length / BLOCK_SIZE;
            if (totalBlocks < 10) return null;

            int effectiveSize = totalBlocks * BLOCK_SIZE;

            // 1. Calculate Expected Indices
            int anchorIndex = calculateAnchorIndex(keys.recognitionKey, effectiveSize, totalBlocks);
            List<Integer> recognitionIndices = calculateRecognitionIndices(keys.recognitionKey, totalBlocks, anchorIndex);

            // 2. Extract and Decrypt Fragments
            List<String> recoveredShares = new ArrayList<>();
            for (int blockIdx : recognitionIndices) {
                int offset = blockIdx * BLOCK_SIZE;
                if (offset + FRAGMENT_LENGTH > buffer.length) continue;

                byte[] encryptedFrag = Arrays.copyOfRange(buffer, offset, offset + FRAGMENT_LENGTH);
                byte[] decryptedFrag = processFragment(encryptedFrag, keys.fragmentKey, blockIdx, Cipher.DECRYPT_MODE); // AES-CTR
                
                // Convert to Hex String for Shamir logic
                recoveredShares.add(bytesToHex(decryptedFrag));
            }

            // 3. Combine Shares
            String reconstructedTag;
            try {
                byte[] tagBytes = Shamir.combine(recoveredShares);
                reconstructedTag = Base64.getEncoder().encodeToString(tagBytes);
            } catch (Exception e) {
                return null; // Failed to combine
            }

            // 4. Verify Tag
            String expectedTag = generateRecognitionTag(keys.recognitionKey);
            if (!reconstructedTag.equals(expectedTag)) {
                return null; // Silent discard
            }

            // --- RECOGNITION SUCCESS ---
            
            // 5. Decrypt Metadata (Anchor)
            byte[] anchorBlock = Arrays.copyOfRange(buffer, anchorIndex * BLOCK_SIZE, (anchorIndex + 1) * BLOCK_SIZE);
            byte[] metaBytes = decryptBlock(anchorBlock, keys.encryptionKey);
            if (metaBytes == null) return null;

            String metaJson = new String(metaBytes, StandardCharsets.UTF_8);
            Metadata metadata = new Gson().fromJson(metaJson, Metadata.class);

            if (!metadata.recognitionTag.equals(expectedTag)) return null;

            // 6. Reconstruct Payload
            int numChunks = (int) Math.ceil((double) metadata.size / MAX_DATA_PER_BLOCK);
            List<Integer> reserved = new ArrayList<>();
            reserved.add(anchorIndex);
            reserved.addAll(recognitionIndices);
            
            List<Integer> layout = generateLayout(metadata.layoutSeed, numChunks, reserved, totalBlocks);
            
            ByteBuffer fileBuffer = ByteBuffer.allocate((int) metadata.size);
            
            for (int blockIdx : layout) {
                byte[] block = Arrays.copyOfRange(buffer, blockIdx * BLOCK_SIZE, (blockIdx + 1) * BLOCK_SIZE);
                byte[] chunk = decryptBlock(block, keys.encryptionKey);
                if (chunk == null) throw new Exception("Chunk corruption");
                fileBuffer.put(chunk);
            }

            // 7. Verification (Simple hash check for now)
            RecognizedArtifact artifact = new RecognizedArtifact();
            artifact.filename = metadata.filename;
            artifact.data = fileBuffer.array();
            artifact.verified = false;
            artifact.trustStatus = "anonymous";
            
            if (metadata.attestation != null) {
                // Future: Verify Ed25519 signature
                artifact.trustStatus = "unverified_id"; 
            }

            return artifact;

        } catch (Exception e) {
            // e.printStackTrace(); 
            return null; // Silent failure
        }
    }

    // --- PRF & HELPERS ---

    private static int calculateAnchorIndex(byte[] key, int totalSize, int blockCount) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(key, "HmacSHA256"));
        
        ByteBuffer buf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(totalSize);
        byte[] sig = hmac.doFinal(buf.array());
        
        ByteBuffer sigBuf = ByteBuffer.wrap(sig).order(ByteOrder.LITTLE_ENDIAN);
        long val = Integer.toUnsignedLong(sigBuf.getInt());
        return (int) (val % blockCount);
    }

    private static List<Integer> calculateRecognitionIndices(byte[] key, int totalBlocks, int anchorIndex) throws Exception {
        List<Integer> indices = new ArrayList<>();
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(key, "HmacSHA256"));

        for (int i = 0; i < RECOGNITION_FRAGMENTS; i++) {
            ByteBuffer buf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt(totalBlocks);
            buf.putInt(i);
            
            byte[] sig = hmac.doFinal(buf.array());
            ByteBuffer sigBuf = ByteBuffer.wrap(sig).order(ByteOrder.LITTLE_ENDIAN);
            long val = Integer.toUnsignedLong(sigBuf.getInt());
            int idx = (int) (val % totalBlocks);

            // Collision Resolution
            int attempts = 0;
            while ((idx == anchorIndex || indices.contains(idx)) && attempts < totalBlocks) {
                idx = (idx + 1) % totalBlocks;
                attempts++;
            }
            indices.add(idx);
        }
        return indices;
    }

    private static String generateRecognitionTag(byte[] key) throws Exception {
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] sig = hmac.doFinal("BES-004-TAG".getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(sig);
    }

    // --- ENCRYPTION PRIMITIVES ---

    private static byte[] processFragment(byte[] data, byte[] key, int blockIndex, int mode) throws Exception {
        // IV for CTR is derived from Block Index (Deterministic)
        // SHA-256(BlockIndex) -> First 16 bytes
        ByteBuffer ivBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN);
        ivBuf.putInt(blockIndex);
        
        java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        byte[] ivHash = digest.digest(ivBuf.array());
        byte[] iv = Arrays.copyOfRange(ivHash, 0, 16);

        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    private static byte[] encryptBlock(byte[] data, byte[] key) throws Exception {
        if (data.length > MAX_DATA_PER_BLOCK) throw new IllegalArgumentException("Data too large for block");

        byte[] plaintext = new byte[BLOCK_SIZE - IV_LENGTH - TAG_LENGTH];
        random.nextBytes(plaintext); // Fill with random noise padding
        
        ByteBuffer view = ByteBuffer.wrap(plaintext).order(ByteOrder.LITTLE_ENDIAN);
        view.putShort(0, (short) data.length); // LEN_HEADER
        System.arraycopy(data, 0, plaintext, LEN_HEADER, data.length); // Payload

        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] block = new byte[BLOCK_SIZE];
        System.arraycopy(iv, 0, block, 0, IV_LENGTH);
        System.arraycopy(ciphertext, 0, block, IV_LENGTH, ciphertext.length);

        return block;
    }

    private static byte[] decryptBlock(byte[] block, byte[] key) {
        if (block.length != BLOCK_SIZE) return null;
        try {
            byte[] iv = Arrays.copyOfRange(block, 0, IV_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(block, IV_LENGTH, block.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);

            ByteBuffer view = ByteBuffer.wrap(plaintext).order(ByteOrder.LITTLE_ENDIAN);
            int dataLen = Short.toUnsignedInt(view.getShort());

            if (dataLen > MAX_DATA_PER_BLOCK) return null;
            return Arrays.copyOfRange(plaintext, LEN_HEADER, LEN_HEADER + dataLen);

        } catch (Exception e) {
            return null; // Auth failure or padding error
        }
    }
    
    // --- UTILS ---

    private static List<Integer> generateLayout(long seed, int numChunks, List<Integer> reserved, int totalBlocks) {
        List<Integer> pool = new ArrayList<>();
        Set<Integer> reservedSet = new HashSet<>(reserved);
        
        for (int i = 0; i < totalBlocks; i++) {
            if (!reservedSet.contains(i)) pool.add(i);
        }

        shuffleArray(pool, seed);
        return pool.subList(0, numChunks);
    }
    
    private static void shuffleArray(List<Integer> array, long seed) {
        long state = seed;
        
        for (int i = array.size() - 1; i > 0; i--) {
            // Next Float (Mulberry32-like)
            state += 0x6D2B79F5L;
            long t = state;
            t = (t ^ (t >>> 15)) * (t | 1L);
            t ^= t + (t ^ (t >>> 7)) * (t | 61L);
            t = (t ^ (t >>> 14));
            double random = (t & 0xFFFFFFFFL) / 4294967296.0;

            int index = (int) Math.floor(random * (i + 1));
            
            // Swap
            int temp = array.get(i);
            array.set(i, array.get(index));
            array.set(index, temp);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
    
    private static byte[] hexToBytes(String s) {
        int len = s.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(s.charAt(i), 16) << 4)
                    + Character.digit(s.charAt(i + 1), 16));
        }
        return data;
    }
}
