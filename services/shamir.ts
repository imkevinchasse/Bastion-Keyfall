import { randomBytes } from '../utils';

// GF(2^8) arithmetic implementation with primitive polynomial x^8 + x^4 + x^3 + x + 1 (0x11b)
const LOG = new Uint8Array(256);
const EXP = new Uint8Array(256);

(function initGF256() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11b; // Irreducible polynomial
  }
  // LOG[0] is undefined technically, but we won't access it usually in this context or handle it manually
})();

function add(a: number, b: number): number {
  return a ^ b;
}

function mul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  let logSum = LOG[a] + LOG[b];
  if (logSum >= 255) logSum -= 255;
  return EXP[logSum];
}

function div(a: number, b: number): number {
  if (b === 0) throw new Error("Division by zero");
  if (a === 0) return 0;
  let logDiff = LOG[a] - LOG[b];
  if (logDiff < 0) logDiff += 255;
  return EXP[logDiff];
}

/**
 * Splits a secret byte array into n shares with a threshold of k.
 * Each share starts with the 'x' coordinate (1 byte).
 */
export function split(secret: Uint8Array, n: number, k: number): string[] {
  if (k > n) throw new Error("Threshold cannot be greater than total shares");
  if (k < 2) throw new Error("Threshold must be at least 2");

  const len = secret.length;
  const shares: Uint8Array[] = new Array(n).fill(null).map(() => new Uint8Array(len + 1));

  // For each byte in the secret, generate a random polynomial of degree k-1
  for (let i = 0; i < len; i++) {
    const coeffs = new Uint8Array(k);
    coeffs[0] = secret[i]; // The secret is the intercept (x=0)
    for (let c = 1; c < k; c++) {
      coeffs[c] = randomBytes(1)[0];
    }

    // Evaluate the polynomial for each share x = 1..n
    for (let x = 1; x <= n; x++) {
      let y = coeffs[0];
      for (let c = 1; c < k; c++) {
        // y += coeff * x^c
        // optimized: Horner's method -> y = y*x + coeff[c] ?
        // Standard evaluation: y = c0 + c1*x + c2*x^2 ...
        // Let's stick to simple term addition for clarity in GF(256)
        
        // Calculate x^c
        let xc = x;
        for(let p=1; p<c; p++) xc = mul(xc, x);
        
        y = add(y, mul(coeffs[c], xc));
      }
      
      shares[x - 1][0] = x; // First byte is the x-coordinate
      shares[x - 1][i + 1] = y; // Subsequent bytes are the y-coordinates
    }
  }

  // Convert to hex strings for easier transport
  return shares.map(s => {
    return Array.from(s).map(b => b.toString(16).padStart(2, '0')).join('');
  });
}

/**
 * Reconstructs the secret from a list of k shares.
 */
export function combine(sharesHex: string[]): Uint8Array {
  const k = sharesHex.length;
  if (k === 0) throw new Error("No shares provided");

  const shares = sharesHex.map(hex => {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes;
  });

  const secretLen = shares[0].length - 1;
  const secret = new Uint8Array(secretLen);

  // For each byte position
  for (let i = 0; i < secretLen; i++) {
    // Lagrange Interpolation at x=0
    let result = 0;
    
    for (let j = 0; j < k; j++) {
      const xj = shares[j][0];
      const yj = shares[j][i + 1];
      
      let numerator = 1;
      let denominator = 1;

      for (let m = 0; m < k; m++) {
        if (j === m) continue;
        const xm = shares[m][0];
        
        // basis = basis * (0 - xm) / (xj - xm)
        // In GF(2^8), subtraction is XOR (same as addition)
        // so (0 - xm) is just xm
        // and (xj - xm) is (xj ^ xm)
        
        numerator = mul(numerator, xm); // x=0 for secret reconstruction
        denominator = mul(denominator, add(xj, xm));
      }
      
      const basis = div(numerator, denominator);
      result = add(result, mul(yj, basis));
    }
    secret[i] = result;
  }

  return secret;
}
