import React, { useState, useRef, useEffect } from 'react';
import { BastionSession } from '../../types';
import { CryptoService } from '../../services/cryptoService';
import JSZip from 'jszip';
import { randomBytes, arrayBufferToBase64, cn } from '../../utils';
import { QRCodeSVG } from 'qrcode.react';

interface ForgeProps {
  session: BastionSession;
}

export const Forge: React.FC<ForgeProps> = ({ session }) => {
  const [file, setFile] = useState<File | null>(null);
  const [isForging, setIsForging] = useState(false);
  const [decoyCount, setDecoyCount] = useState(2); 
  const [progress, setProgress] = useState<{current: number, total: number, status: string} | null>(null);
  const [downloadInfo, setDownloadInfo] = useState<{ url: string, name: string, count: number, decoys: number } | null>(null);
  const [embedCode, setEmbedCode] = useState<string | null>(null);
  const [identityFingerprint, setIdentityFingerprint] = useState<string>("");
  const [fullPublicKey, setFullPublicKey] = useState<string>("");
  const [showIdentity, setShowIdentity] = useState(false);
  
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    CryptoService.exportPublicKey(session.identityKey.publicKey).then(key => {
        setFullPublicKey(key);
        const buffer = new TextEncoder().encode(key);
        crypto.subtle.digest('SHA-256', buffer).then(hash => {
            const hex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
            setIdentityFingerprint(hex.substring(0, 16).toUpperCase());
        });
    });
  }, [session]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setFile(e.target.files[0]);
      setDownloadInfo(null);
      setEmbedCode(null);
    }
  };

  const generateRandomFilename = () => {
    const bytes = randomBytes(4);
    const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    return `data_${hex}.bin`; 
  };

  const processForge = async () => {
    if (!file) return;
    setIsForging(true);
    setEmbedCode(null);
    
    try {
      await new Promise(r => setTimeout(r, 50));
      
      const zip = new JSZip();
      let realParts = 0;
      
      const shouldGenerateEmbed = file.size < 50 * 1024 * 1024; // 50MB Limit
      const embedParts: string[] = [];
      const identity = session.identityKey;
      const estimatedParts = Math.ceil(file.size / (8 * 1024 * 1024)) || 1;
      const totalExpectedSteps = estimatedParts + decoyCount;
      let processedSteps = 0;

      const decoyPromises = Array.from({ length: decoyCount }).map(async () => {
          const buffer = await CryptoService.forgeDecoyAsync(session.fragmentKey);
          return buffer;
      });

      for await (const { envelope, part, total } of CryptoService.forgeArtifacts(
        file, 
        session.recognitionKey, 
        session.encryptionKey, 
        session.fragmentKey,
        identity, 
        false 
      )) {
        const obfuscatedName = generateRandomFilename();
        zip.file(obfuscatedName, envelope);
        
        if (shouldGenerateEmbed) {
            embedParts.push(`<kf data-v="1">${arrayBufferToBase64(envelope.buffer)}</kf>`);
        }
        
        realParts = part;
        processedSteps++;
        
        setProgress({ current: part, total: total + decoyCount, status: 'ENCRYPTING PAYLOAD' });
        await new Promise(r => setTimeout(r, 0)); // Yield
      }

      setProgress({ current: processedSteps, total: totalExpectedSteps, status: 'GENERATING DECOYS' });
      const decoys = await Promise.all(decoyPromises);
      for (const decoy of decoys) {
          const obfuscatedName = generateRandomFilename();
          zip.file(obfuscatedName, decoy);
          
          if (shouldGenerateEmbed) {
              embedParts.push(`<kf data-v="1">${arrayBufferToBase64(decoy.buffer)}</kf>`);
          }
          
          processedSteps++;
      }

      setProgress({ current: processedSteps, total: totalExpectedSteps, status: 'PACKAGING' });
      
      const content = await zip.generateAsync({ 
          type: 'blob',
          compression: "STORE", 
          streamFiles: true 
      });
      
      const safeName = file.name.replace(/\.[^/.]+$/, "").replace(/[^a-z0-9]/gi, '_').toLowerCase();
      
      setDownloadInfo({
          url: URL.createObjectURL(content),
          name: `${safeName}.keyfall`,
          count: realParts + decoyCount,
          decoys: decoyCount
      });

      if (shouldGenerateEmbed) {
        const shuffled = embedParts.sort(() => Math.random() - 0.5);
        const embedBlock = `<!-- Bastion Keyfall Artifacts (BES-005) -->\n<!-- Add this to your personal website body. -->\n<!-- Clients will automatically scan and detect these envelopes. -->\n<div id="bastion-container" style="display:none;">\n  ${shuffled.join('\n  ')}\n</div>`;
        setEmbedCode(embedBlock);
      } else {
          setEmbedCode("<!-- File too large for embed code generation. Use the downloaded .keyfall archive. -->");
      }
      
    } catch (e) {
      console.error(e);
      alert("Encryption Error: " + (e as Error).message);
    } finally {
      setIsForging(false);
      setProgress(null);
    }
  };

  const reset = () => {
    setFile(null);
    setDownloadInfo(null);
    setEmbedCode(null);
    setProgress(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  return (
    <div className="space-y-12 animate-slide-up">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div>
           <h2 className="text-3xl font-bold text-graphite mb-2">ARTIFACT GENERATOR</h2>
           <p className="text-mutedblue text-sm max-w-xl">
             Configure encryption parameters to generate BES-004 compliant artifacts. 
           </p>
        </div>
        <div className="text-right hidden md:block">
           <span className="text-xs font-mono text-rust block">MODE: WRITE</span>
           <span className="text-xs font-mono text-graphite block">STATUS: {downloadInfo ? 'COMPLETE' : 'STANDBY'}</span>
        </div>
      </div>

      {!downloadInfo ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
          
          {/* Main Config Form */}
          <div className="lg:col-span-2 space-y-8 bg-surface p-8 border border-graphite/10 shadow-sm">
            
            {/* 1. Input Source */}
            <div className="space-y-4">
               <h3 className="text-xs font-bold uppercase tracking-widest text-graphite flex items-center gap-2">
                 <span className="w-2 h-2 bg-rust"></span> Input Source
               </h3>
               <div 
                 onClick={() => !file && fileInputRef.current?.click()}
                 className={cn(
                   "relative border-2 border-dashed p-10 text-center transition-all duration-300 group cursor-pointer bg-offwhite/30",
                   file ? "border-solid border-graphite bg-surface" : "border-graphite/20 hover:border-graphite/50 hover:bg-offwhite"
                 )}
               >
                 <input 
                   type="file" 
                   ref={fileInputRef}
                   className="hidden" 
                   onChange={handleFileChange}
                 />
                 {file ? (
                    <div className="flex items-center justify-between">
                       <div className="text-left">
                          <p className="font-bold text-lg text-graphite">{file.name}</p>
                          <p className="font-mono text-xs text-mutedblue mt-1">{(file.size / 1024 / 1024).toFixed(2)} MB RAW</p>
                       </div>
                       <button onClick={(e) => { e.stopPropagation(); reset(); }} className="px-4 py-2 bg-offwhite hover:bg-rust hover:text-white transition-colors text-xs font-bold uppercase tracking-wider">
                           Remove
                       </button>
                    </div>
                 ) : (
                    <div className="py-2 space-y-2">
                       <p className="font-bold text-graphite text-lg group-hover:text-rust transition-colors">DRAG FILE OR CLICK TO BROWSE</p>
                       <p className="text-xs text-mutedblue font-mono uppercase tracking-wide">Any binary format accepted</p>
                    </div>
                 )}
               </div>
            </div>

            <hr className="border-graphite/10" />

            {/* 2. Parameters */}
            <div className="space-y-6">
                <h3 className="text-xs font-bold uppercase tracking-widest text-graphite flex items-center gap-2">
                  <span className="w-2 h-2 bg-mutedblue"></span> Configuration
                </h3>
                
                <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
                    <div className="p-4 bg-offwhite/50 border border-graphite/5">
                        <label className="block text-xs font-bold uppercase mb-4 text-mutedblue">Noise Injection (Decoys)</label>
                        <div className="flex items-center gap-4">
                            <input 
                                type="range" 
                                min="0" 
                                max="5" 
                                step="1"
                                value={decoyCount}
                                onChange={(e) => setDecoyCount(parseInt(e.target.value))}
                                className="w-full h-1 bg-graphite/20 accent-rust cursor-pointer appearance-none"
                            />
                            <div className="w-10 h-10 flex items-center justify-center bg-white border border-graphite/10 font-mono font-bold text-lg">
                                {decoyCount}
                            </div>
                        </div>
                        <p className="text-[10px] text-mutedblue mt-3 leading-tight">
                            Adds {decoyCount} fake envelopes per real envelope. Higher values increase size but improve plausibility.
                        </p>
                    </div>
                    
                    <div className="p-4 bg-offwhite/50 border border-graphite/5">
                         <div className="flex justify-between items-start mb-4">
                             <label className="block text-xs font-bold uppercase text-mutedblue">Signing Identity</label>
                             <button 
                                onClick={() => setShowIdentity(!showIdentity)}
                                className="text-[10px] font-bold text-rust hover:text-graphite uppercase tracking-wider border-b border-rust hover:border-graphite"
                            >
                                {showIdentity ? 'Hide' : 'View'}
                            </button>
                         </div>
                         <div className="font-mono text-xs text-graphite break-all bg-white p-2 border border-graphite/10">
                             {identityFingerprint ? `${identityFingerprint.substring(0, 24)}...` : 'Generating...'}
                         </div>
                         
                         {showIdentity && (
                             <div className="mt-4 p-4 bg-white border border-graphite/10 flex flex-col items-center animate-fade-in">
                                 <QRCodeSVG value={fullPublicKey} size={120} />
                                 <p className="text-[10px] font-mono text-mutedblue mt-2 text-center">Ed25519 Public Key</p>
                             </div>
                         )}
                    </div>
                </div>
            </div>

            {/* Action */}
            <div className="pt-4">
                {isForging ? (
                    <div className="space-y-3 p-6 bg-graphite text-white">
                         <div className="flex justify-between text-xs font-bold uppercase tracking-widest">
                             <span>{progress?.status}</span>
                             <span>{progress ? Math.round((progress.current / progress.total) * 100) : 0}%</span>
                         </div>
                         <div className="w-full bg-white/20 h-1">
                             <div 
                                className="bg-rust h-full transition-all duration-300 ease-out" 
                                style={{ width: `${progress ? (progress.current / progress.total) * 100 : 0}%` }}
                             />
                         </div>
                    </div>
                ) : (
                    <button 
                        onClick={processForge}
                        disabled={!file}
                        className="group relative w-full bg-graphite text-white py-5 font-bold uppercase tracking-widest overflow-hidden disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                        <span className="relative z-10 group-hover:text-offwhite transition-colors">Initialize Encryption</span>
                        <div className="absolute inset-0 h-full w-full bg-rust transform translate-y-full group-hover:translate-y-0 transition-transform duration-300 ease-in-out"></div>
                    </button>
                )}
            </div>
          </div>

          {/* Info Side Panel */}
          <div className="space-y-6">
              <div className="p-6 bg-surface border border-graphite/10 shadow-sm">
                  <h4 className="font-bold text-xs mb-6 uppercase tracking-widest text-mutedblue border-b border-graphite/10 pb-2">Technical Specs</h4>
                  <ul className="space-y-4 text-xs font-mono text-mutedblue">
                      <li className="flex justify-between items-center">
                          <span>ALGORITHM</span>
                          <span className="text-graphite font-bold bg-offwhite px-2 py-1">AES-256-GCM</span>
                      </li>
                      <li className="flex justify-between items-center">
                          <span>KDF</span>
                          <span className="text-graphite font-bold bg-offwhite px-2 py-1">ARGON2ID</span>
                      </li>
                      <li className="flex justify-between items-center">
                          <span>SIGNATURE</span>
                          <span className="text-graphite font-bold bg-offwhite px-2 py-1">ED25519</span>
                      </li>
                      <li className="flex justify-between items-center">
                          <span>BLOCK SIZE</span>
                          <span className="text-graphite font-bold bg-offwhite px-2 py-1">4096 B</span>
                      </li>
                  </ul>
              </div>

              <div className="bg-rust/5 border-l-4 border-rust p-6">
                  <h4 className="font-bold text-xs text-rust mb-2 uppercase tracking-wide">Usage Warning</h4>
                  <p className="text-xs text-mutedblue leading-relaxed">
                      Do not lose your passphrase. Recovery is mathematically impossible.
                      Artifacts are durable but require precise key reconstruction.
                  </p>
              </div>
          </div>

        </div>
      ) : (
        /* Results View */
        <div className="max-w-4xl mx-auto animate-fade-in">
           <div className="bg-surface border border-graphite/10 shadow-lg p-10 space-y-10">
               <div className="flex items-center justify-between border-b border-graphite/10 pb-6">
                   <div>
                       <h3 className="text-2xl font-bold text-graphite uppercase tracking-tight">Generation Complete</h3>
                       <p className="text-sm font-mono text-rust mt-1">
                           ID: {crypto.randomUUID().split('-')[0].toUpperCase()}
                       </p>
                   </div>
                   <button 
                     onClick={reset}
                     className="text-xs font-bold text-mutedblue hover:text-graphite uppercase tracking-widest border border-transparent hover:border-graphite px-4 py-2 transition-all"
                   >
                       Start New Session
                   </button>
               </div>

               <div className="grid grid-cols-2 gap-6 text-sm">
                   <div className="bg-offwhite p-6 border border-graphite/5">
                       <span className="block text-[10px] text-mutedblue uppercase tracking-widest mb-2">Total Envelopes</span>
                       <span className="font-mono font-bold text-3xl text-graphite">{downloadInfo.count}</span>
                   </div>
                   <div className="bg-offwhite p-6 border border-graphite/5">
                       <span className="block text-[10px] text-mutedblue uppercase tracking-widest mb-2">Decoy Ratio</span>
                       <span className="font-mono font-bold text-3xl text-graphite">{downloadInfo.decoys}:{downloadInfo.count - downloadInfo.decoys}</span>
                   </div>
               </div>

               <div className="space-y-6">
                   <a 
                     href={downloadInfo.url}
                     download={downloadInfo.name}
                     className="block w-full bg-graphite text-white text-center py-5 font-bold uppercase tracking-widest hover:bg-rust transition-colors"
                   >
                       Download Artifact Package (.keyfall)
                   </a>
                   
                   {embedCode && (
                       <div className="space-y-2">
                           <label className="block text-xs font-bold uppercase text-graphite">Web Embed Module (BES-005)</label>
                           <div className="relative group">
                                <textarea 
                                    readOnly
                                    value={embedCode}
                                    onClick={(e) => e.currentTarget.select()}
                                    className="w-full h-40 p-5 font-mono text-[10px] leading-relaxed bg-graphite text-offwhite focus:outline-none resize-none selection:bg-rust"
                                />
                                <div className="absolute top-2 right-2 text-[10px] bg-white/10 text-white px-2 py-1 uppercase tracking-wider pointer-events-none">
                                    Read-Only
                                </div>
                           </div>
                           <p className="text-[10px] text-mutedblue uppercase tracking-wide">
                               Copy to HTML body. No external dependencies required.
                           </p>
                       </div>
                   )}
               </div>
           </div>
        </div>
      )}
    </div>
  );
};