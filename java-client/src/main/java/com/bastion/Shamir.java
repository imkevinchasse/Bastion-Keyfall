package com.bastion;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * Shamir's Secret Sharing over GF(2^8).
 * Compatible with Bastion Keyfall TypeScript implementation.
 * Primitive Polynomial: x^8 + x^4 + x^3 + x + 1 (0x11b)
 */
public class Shamir {

    private static final int[] LOG = new int[256];
    private static final int[] EXP = new int[256];
    private static final SecureRandom random = new SecureRandom();

    static {
        // Initialize GF(256) Log/Exp tables
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11b; // Irreducible polynomial
        }
        // LOG[0] is undefined, handled in mul/div
    }

    private static int add(int a, int b) {
        return a ^ b;
    }

    private static int mul(int a, int b) {
        if (a == 0 || b == 0) return 0;
        int logSum = LOG[a] + LOG[b];
        if (logSum >= 255) logSum -= 255;
        return EXP[logSum];
    }

    private static int div(int a, int b) {
        if (b == 0) throw new ArithmeticException("Division by zero in GF(256)");
        if (a == 0) return 0;
        int logDiff = LOG[a] - LOG[b];
        if (logDiff < 0) logDiff += 255;
        return EXP[logDiff];
    }

    /**
     * Splits a secret byte array into n shares with a threshold of k.
     * @param secret The data to split
     * @param n Total number of shares
     * @param k Threshold to reconstruct
     * @return List of Hex-encoded share strings
     */
    public static List<String> split(byte[] secret, int n, int k) {
        if (k > n) throw new IllegalArgumentException("Threshold cannot be greater than total shares");
        if (k < 2) throw new IllegalArgumentException("Threshold must be at least 2");

        int len = secret.length;
        byte[][] shares = new byte[n][len + 1];

        // For each byte in the secret, generate a random polynomial of degree k-1
        for (int i = 0; i < len; i++) {
            int[] coeffs = new int[k];
            coeffs[0] = secret[i] & 0xFF; // The secret is the intercept (x=0)
            
            // Random coefficients
            for (int c = 1; c < k; c++) {
                coeffs[c] = random.nextInt(256);
            }

            // Evaluate the polynomial for each share x = 1..n
            for (int x = 1; x <= n; x++) {
                int y = coeffs[0];
                for (int c = 1; c < k; c++) {
                    // y += coeff * x^c
                    // Calculate x^c manually or iteratively
                    int xc = x;
                    for (int p = 1; p < c; p++) xc = mul(xc, x);
                    
                    y = add(y, mul(coeffs[c], xc));
                }

                shares[x - 1][0] = (byte) x; // First byte is x-coordinate
                shares[x - 1][i + 1] = (byte) y; // Subsequent bytes are y-coordinates
            }
        }

        List<String> hexShares = new ArrayList<>();
        for (byte[] share : shares) {
            hexShares.add(bytesToHex(share));
        }
        return hexShares;
    }

    /**
     * Reconstructs the secret from a list of shares.
     * Each share string is Hex encoded.
     * Byte 0 of share is x-coordinate. Remaining bytes are y-coordinates.
     */
    public static byte[] combine(List<String> sharesHex) {
        if (sharesHex.isEmpty()) throw new IllegalArgumentException("No shares provided");

        int k = sharesHex.size();
        byte[][] shares = new byte[k][];
        
        for (int i = 0; i < k; i++) {
            shares[i] = hexToBytes(sharesHex.get(i));
        }

        int secretLen = shares[0].length - 1;
        byte[] secret = new byte[secretLen];

        // For each byte position of the secret
        for (int i = 0; i < secretLen; i++) {
            // Lagrange Interpolation at x=0
            int result = 0;

            for (int j = 0; j < k; j++) {
                int xj = shares[j][0] & 0xFF;
                int yj = shares[j][i + 1] & 0xFF;

                int numerator = 1;
                int denominator = 1;

                for (int m = 0; m < k; m++) {
                    if (j == m) continue;
                    int xm = shares[m][0] & 0xFF;

                    // basis = basis * (0 - xm) / (xj - xm)
                    // In GF(2^8), subtraction is XOR. (0 - xm) is xm.
                    numerator = mul(numerator, xm); 
                    denominator = mul(denominator, add(xj, xm));
                }

                int basis = div(numerator, denominator);
                result = add(result, mul(yj, basis));
            }
            secret[i] = (byte) result;
        }

        return secret;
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

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
