import React, { useState, useEffect } from 'react';
import { BastionSession } from '../../types';
import { CryptoService } from '../../services/cryptoService';
import { generateSecurePassphrase } from '../../utils';
import { Eye, EyeOff, RefreshCw, Copy, Check } from 'lucide-react';
import { Logo } from '../Logo';

interface VaultAccessProps {
  onUnlock: (session: BastionSession) => void;
}

const HERO_LINES = [
  "POSSESSION IS NOT ACCESS",
  "YOUR FILE CAN BE EVERYWHERE—AND STILL UNREADABLE",
  "THEY CAN COPY IT. THEY CAN HOST IT. THEY STILL CAN’T TELL WHAT IT IS",
  "STORAGE IS COMPROMISED. POSSESSION MEANS NOTHING",
  "RECOGNITION IS THE GATE—NOT STORAGE",
  "INDISTINGUISHABLE FROM NOISE. RECOGNIZABLE ONLY WITH THE KEY",
  "FILES THAT EXIST, BUT DON’T REVEAL THEMSELVES",
  "NO SERVERS. NO ACCOUNTS. NO TRACE"
];

export const VaultAccess: React.FC<VaultAccessProps> = ({ onUnlock }) => {
  // Initialize with a secure passphrase by default
  const [password, setPassword] = useState(() => generateSecurePassphrase(32));
  const [showPassword, setShowPassword] = useState(true);
  const [isDeriving, setIsDeriving] = useState(false);
  const [isDetailsOpen, setIsDetailsOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  
  const [heroIndex, setHeroIndex] = useState(0);
  const [fadeState, setFadeState] = useState<'in' | 'out'>('in');

  useEffect(() => {
    const timer = setInterval(() => {
      setFadeState('out');
      setTimeout(() => {
        setHeroIndex((prev) => (prev + 1) % HERO_LINES.length);
        setFadeState('in');
      }, 500);
    }, 5000);

    return () => clearInterval(timer);
  }, []);

  const handleRegenerate = () => {
    setPassword(generateSecurePassphrase(32));
    setShowPassword(true); // Ensure they see the new key
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(password);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;

    const cleanPassword = password.trim();
    if (!cleanPassword) return;

    setIsDeriving(true);
    
    setTimeout(async () => {
      try {
        const fixedSalt = new TextEncoder().encode("BASTION_PROTOCOL_V1_SALT"); 
        const rootKey = await CryptoService.deriveRootKey(cleanPassword, fixedSalt);
        const { recognitionKey, encryptionKey, fragmentKey } = await CryptoService.deriveSubKeys(rootKey);
        const identityKey = await CryptoService.generateIdentityKeyPair();
        
        onUnlock({
          rootKey,
          recognitionKey,
          encryptionKey,
          fragmentKey,
          identityKey,
          sessionId: crypto.randomUUID()
        });
      } catch (err) {
        console.error(err);
      } finally {
        setIsDeriving(false);
      }
    }, 100);
  };

  const scrollToTech = () => {
    document.getElementById('tech-details')?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen bg-offwhite text-graphite font-sans relative">
      
      {/* Brand Header - Centered & Balanced */}
      <div className="absolute top-0 left-0 w-full pt-20 flex flex-col items-center justify-center gap-5 select-none animate-fade-in z-10">
         <Logo className="h-12 w-12 md:h-16 md:w-16 text-graphite" />
         <span className="font-bold text-3xl md:text-5xl tracking-tight text-graphite text-center leading-none">BASTION KEYFALL</span>
      </div>

      <div className="max-w-5xl mx-auto px-6 pt-72 pb-32 space-y-32">
        {/* Padding adjusted to 72 (approx 288px) to clear header but not leave massive gap */}
        
        {/* Hero Section */}
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-16 items-start">
          <div className="space-y-8">
            <div className="min-h-[220px] flex items-end">
              <h1 className="text-4xl lg:text-5xl font-bold tracking-tight text-graphite leading-[1.1] transition-opacity duration-500 ease-in-out">
                <span className={fadeState === 'in' ? 'opacity-100' : 'opacity-0'}>
                  {HERO_LINES[heroIndex]}
                </span>
              </h1>
            </div>
            <p className="text-lg text-mutedblue leading-relaxed max-w-md">
              Files are indistinguishable from random noise until recognized by a client with the proper passphrase and session key.
            </p>
          </div>
          
          <div className="bg-surface p-8 lg:p-10 border border-graphite/10 shadow-sm lg:mt-12">
             <h2 className="text-sm font-bold uppercase tracking-widest text-rust mb-6">Initialize Session</h2>
             <form onSubmit={handleSubmit} className="space-y-6">
                <div>
                  <label className="sr-only">Passphrase</label>
                  <div className="relative flex items-center group shadow-sm">
                    <input 
                      type={showPassword ? "text" : "password"} 
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      disabled={isDeriving}
                      placeholder="Enter or generate passphrase..."
                      className="w-full bg-graphite border border-graphite p-4 pr-32 text-white focus:outline-none focus:ring-1 focus:ring-rust transition-all placeholder:text-gray-500 font-mono text-sm selection:bg-rust selection:text-white"
                      autoFocus
                    />
                    {/* Controls inside the input block - adjusted for dark background */}
                    <div className="absolute right-2 flex items-center gap-1 bg-graphite pl-2">
                       <button
                        type="button"
                        onClick={handleRegenerate}
                        className="p-2 text-gray-500 hover:text-white transition-colors"
                        title="Regenerate Passphrase"
                       >
                         <RefreshCw size={16} />
                       </button>
                       <button
                        type="button"
                        onClick={handleCopy}
                        className="p-2 text-gray-500 hover:text-white transition-colors"
                        title="Copy to Clipboard"
                       >
                         {copied ? <Check size={16} className="text-green-500" /> : <Copy size={16} />}
                       </button>
                       <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="p-2 text-gray-500 hover:text-white transition-colors"
                        title={showPassword ? "Hide Passphrase" : "Show Passphrase"}
                       >
                         {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                       </button>
                    </div>
                  </div>
                  <div className="flex justify-between mt-2">
                    <p className="text-[10px] text-mutedblue uppercase tracking-wide">
                      {password.length < 12 ? <span className="text-rust">Weak Strength</span> : "High Entropy Generated"}
                    </p>
                    {showPassword && (
                        <p className="text-[10px] text-rust uppercase tracking-wide animate-fade-in">
                           Warning: Save this key.
                        </p>
                    )}
                  </div>
                </div>
                <div className="flex flex-col sm:flex-row gap-4">
                  <button 
                    type="submit" 
                    disabled={isDeriving || !password}
                    className="flex-1 bg-graphite text-white px-6 py-4 font-bold tracking-wide hover:bg-black transition-colors disabled:opacity-50"
                  >
                    {isDeriving ? 'DERIVING KEYS...' : 'START SESSION'}
                  </button>
                  <button 
                    type="button"
                    onClick={scrollToTech}
                    className="flex-1 border border-graphite/20 text-graphite px-6 py-4 font-bold tracking-wide hover:bg-offwhite transition-colors"
                  >
                    PROTOCOL SPECS
                  </button>
                </div>
                <p className="text-xs text-mutedblue text-center pt-2">
                  Keys exist in memory only. No tracking. No persistence.
                </p>
             </form>
          </div>
        </section>

        {/* Threat Model Grid */}
        <section className="space-y-12">
          <div className="flex items-center gap-4">
            <h2 className="text-2xl font-bold text-graphite">THREAT MODEL</h2>
            <div className="h-px bg-graphite/10 flex-1"></div>
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
            <div className="group">
              <h3 className="font-bold text-sm uppercase tracking-wider mb-3 text-rust group-hover:text-graphite transition-colors">Monitored Networks</h3>
              <p className="text-mutedblue leading-relaxed text-sm">Metadata, file size, and timing can expose intent. Keyfall removes semantic identity, leaving only noise.</p>
            </div>
            <div className="group">
              <h3 className="font-bold text-sm uppercase tracking-wider mb-3 text-rust group-hover:text-graphite transition-colors">Compromised Devices</h3>
              <p className="text-mutedblue leading-relaxed text-sm">Keys exist only in volatile memory. Closing the session wipes all cryptographic material instantly.</p>
            </div>
            <div className="group">
              <h3 className="font-bold text-sm uppercase tracking-wider mb-3 text-rust group-hover:text-graphite transition-colors">Brute Force</h3>
              <p className="text-mutedblue leading-relaxed text-sm">Argon2id ensures memory-hard key derivation to slow parallel attacks on captured artifacts.</p>
            </div>
          </div>
        </section>

        {/* How Keyfall Works */}
        <section className="space-y-12 bg-surface p-8 lg:p-12 border border-graphite/10">
          <div className="flex items-center justify-between mb-8">
             <h2 className="text-2xl font-bold text-graphite">OPERATIONAL LOGIC</h2>
             <span className="text-xs font-mono text-rust">[BES-004]</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-12 gap-y-10">
            <div className="flex gap-4">
              <span className="text-4xl font-light text-graphite/20 font-mono">01</span>
              <div>
                <span className="font-bold text-graphite block mb-1">Carrier-Agnostic Artifacts</span>
                <p className="text-sm text-mutedblue leading-relaxed">Files can inhabit images, binaries, markup, or raw streams. No extension reveals purpose.</p>
              </div>
            </div>
            <div className="flex gap-4">
              <span className="text-4xl font-light text-graphite/20 font-mono">02</span>
              <div>
                <span className="font-bold text-graphite block mb-1">Decoy Injection</span>
                <p className="text-sm text-mutedblue leading-relaxed">High-entropy decoy fragments make real files statistically indistinguishable from noise.</p>
              </div>
            </div>
            <div className="flex gap-4">
              <span className="text-4xl font-light text-graphite/20 font-mono">03</span>
              <div>
                <span className="font-bold text-graphite block mb-1">Offline, Zero-Knowledge</span>
                <p className="text-sm text-mutedblue leading-relaxed">No servers, accounts, or remote APIs. All computation occurs locally in the browser.</p>
              </div>
            </div>
            <div className="flex gap-4">
              <span className="text-4xl font-light text-graphite/20 font-mono">04</span>
              <div>
                <span className="font-bold text-graphite block mb-1">Fragmented Recognition</span>
                <p className="text-sm text-mutedblue leading-relaxed">Shamir Secret Sharing splits recognition tags. Only authorized clients can reconstruct the secret.</p>
              </div>
            </div>
          </div>
        </section>

        {/* Technical Details (Expandable) */}
        <section id="tech-details" className="border-t border-graphite/10 pt-12">
          <button 
            onClick={() => setIsDetailsOpen(!isDetailsOpen)}
            className="w-full text-left flex justify-between items-center group focus:outline-none"
          >
            <h2 className="text-2xl font-bold text-graphite group-hover:text-mutedblue transition-colors">TECHNICAL SPECIFICATIONS</h2>
            <div className={`w-8 h-8 flex items-center justify-center border border-graphite/20 rounded-full transition-transform duration-300 ${isDetailsOpen ? 'rotate-180 bg-graphite text-white' : ''}`}>
               <span className="font-bold text-lg leading-none mb-0.5">{isDetailsOpen ? '−' : '+'}</span>
            </div>
          </button>
          
          <div className={`grid transition-all duration-500 ease-in-out ${isDetailsOpen ? 'grid-rows-[1fr] opacity-100 mt-8' : 'grid-rows-[0fr] opacity-0'}`}>
            <div className="overflow-hidden">
               <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 text-sm text-mutedblue">
                 <div className="border border-graphite/10 p-4">
                    <strong className="block text-graphite mb-1">Envelope Geometry</strong>
                    Linear sequence of fixed-size blocks (4KB)
                 </div>
                 <div className="border border-graphite/10 p-4">
                    <strong className="block text-graphite mb-1">Anchor Determination</strong>
                    HMAC-based deterministic block for metadata
                 </div>
                 <div className="border border-graphite/10 p-4">
                    <strong className="block text-graphite mb-1">Recognition Fragments</strong>
                    5 fragments per secret, threshold 3
                 </div>
                 <div className="border border-graphite/10 p-4">
                    <strong className="block text-graphite mb-1">Obfuscation</strong>
                    AES-CTR encrypts fragments with block index IVs
                 </div>
                 <div className="border border-graphite/10 p-4">
                    <strong className="block text-graphite mb-1">Payload Encryption</strong>
                    AES-GCM with random IV per block
                 </div>
                 <div className="border border-graphite/10 p-4 bg-offwhite/50">
                    <strong className="block text-graphite mb-1">Reference</strong>
                    <span className="text-mutedblue text-xs block mt-1">Protocol Spec BES-004 (Internal)</span>
                 </div>
               </div>
            </div>
          </div>
        </section>

        <footer className="pt-24 pb-12 border-t border-graphite/10 flex flex-col md:flex-row justify-between items-end gap-6 select-none">
          <div className="flex items-center gap-4 text-[10px] font-bold uppercase tracking-[0.25em] text-graphite">
             <span>Protocol: BES-004</span>
          </div>
          <div className="text-[10px] font-medium uppercase tracking-[0.2em] text-mutedblue/60">
             Zero-Knowledge Architecture
          </div>
        </footer>

      </div>
    </div>
  );
};