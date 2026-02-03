import React, { useState, useRef } from 'react';
import { BastionSession } from '../../types';
import { CryptoService } from '../../services/cryptoService';
import JSZip from 'jszip';
import { cn } from '../../utils';

interface InspectProps {
  session: BastionSession;
}

interface StreamGroup {
  id: string;
  filename: string;
  totalParts: number;
  partsFound: number[];
  isComplete: boolean;
  dataParts: Map<number, Uint8Array>;
  mimeType: string;
  originalSize: number;
  trustStatus: 'verified' | 'anonymous' | 'invalid' | 'untrusted';
  contentHash?: string;
  signerFingerprint?: string;
}

export const Inspect: React.FC<InspectProps> = ({ session }) => {
  const [isScanning, setIsScanning] = useState(false);
  const [streams, setStreams] = useState<Map<string, StreamGroup>>(new Map<string, StreamGroup>());
  const [trustedKeys, setTrustedKeys] = useState<Set<string>>(new Set()); 
  const [newTrustInput, setNewTrustInput] = useState("");
  
  const fileInputRef = useRef<HTMLInputElement>(null);

  const getFingerprint = async (key: string) => {
      const buffer = new TextEncoder().encode(key);
      const hash = await crypto.subtle.digest('SHA-256', buffer);
      const hex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
      return hex.substring(0, 16).toUpperCase();
  };

  const processFiles = async (files: File[]) => {
    setIsScanning(true);
    const newStreams = new Map<string, StreamGroup>(streams);
    const filesToProcess: ArrayBuffer[] = [];

    for (const file of files) {
        if (file.name.endsWith('.keyfall') || file.name.endsWith('.zip') || file.type === 'application/zip') {
            try {
                const zip = await JSZip.loadAsync(file);
                const entries = Object.keys(zip.files);
                for (const filename of entries) {
                    if (!zip.files[filename].dir) {
                        const buffer = await zip.files[filename].async('arraybuffer');
                        filesToProcess.push(buffer);
                    }
                }
            } catch (e) {
                filesToProcess.push(await file.arrayBuffer());
            }
        } else {
            filesToProcess.push(await file.arrayBuffer());
        }
    }

    for (const buffer of filesToProcess) {
        try {
            const res = await CryptoService.inspectEnvelope(
                buffer,
                session.recognitionKey,
                session.encryptionKey,
                session.fragmentKey
            );

            if (res) {
                const sid = res.metadata.streamId;
                if (!newStreams.has(sid)) {
                    let fingerprint = undefined;
                    if (res.signerPublicKey) {
                        fingerprint = await getFingerprint(res.signerPublicKey);
                    }

                    newStreams.set(sid, {
                        id: sid,
                        filename: res.metadata.filename,
                        totalParts: res.metadata.totalParts || 1,
                        partsFound: [],
                        isComplete: false,
                        dataParts: new Map(),
                        mimeType: res.metadata.mimeType,
                        originalSize: res.metadata.originalSize || res.metadata.size,
                        trustStatus: res.trustStatus as any,
                        contentHash: res.contentHash,
                        signerFingerprint: fingerprint
                    });
                }
                
                const group = newStreams.get(sid)!;
                if (!group.dataParts.has(res.metadata.partIndex)) {
                    group.partsFound.push(res.metadata.partIndex);
                    group.dataParts.set(res.metadata.partIndex, res.data);
                    group.partsFound.sort((a,b) => a-b);
                    group.isComplete = group.partsFound.length === group.totalParts;
                }
            }
        } catch (e) {
            console.error(e);
        }
    }

    setStreams(newStreams);
    setIsScanning(false);
  };

  const downloadStream = (group: StreamGroup) => {
      if (!group.isComplete) return;
      
      const fullBuffer = new Uint8Array(group.originalSize);
      let offset = 0;
      for(let i=0; i<group.totalParts; i++) {
          const partData = group.dataParts.get(i);
          if (partData) {
              fullBuffer.set(partData, offset);
              offset += partData.length;
          }
      }
      
      const blob = new Blob([fullBuffer], { type: group.mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = group.filename;
      a.click();
      URL.revokeObjectURL(url);
  };

  const toggleTrust = (fingerprint: string) => {
      const newSet = new Set(trustedKeys);
      if (newSet.has(fingerprint)) newSet.delete(fingerprint);
      else newSet.add(fingerprint);
      setTrustedKeys(newSet);
  };

  const handleManualTrust = () => {
      if (!newTrustInput) return;
      const sanitized = newTrustInput.trim().toUpperCase().replace(/[^A-F0-9]/g, '').substring(0, 16);
      if (sanitized.length > 0) {
          toggleTrust(sanitized);
          setNewTrustInput("");
      }
  };

  const streamList: StreamGroup[] = Array.from(streams.values());

  return (
    <div className="space-y-10 animate-slide-up">
      
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 border-b border-graphite/10 pb-6">
        <div>
           <h2 className="text-3xl font-bold text-graphite mb-2">ARTIFACT RECEIVER</h2>
           <p className="text-mutedblue text-sm max-w-xl">
             Ingest streams. Decrypt recognition fragments. Reconstruct payloads.
           </p>
        </div>
        <div>
            <button 
                onClick={() => setStreams(new Map())}
                className="px-4 py-2 border border-graphite/20 hover:bg-rust hover:text-white hover:border-rust transition-colors text-xs font-bold uppercase tracking-widest text-mutedblue"
            >
                Clear Workspace
            </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-8">
          
          {/* Main Workspace */}
          <div className="lg:col-span-3 space-y-8">
              
              {/* Drop Zone */}
              <div 
                 onClick={() => !isScanning && fileInputRef.current?.click()}
                 className={cn(
                   "relative border-2 border-dashed p-8 text-center transition-all duration-300 cursor-pointer bg-surface hover:bg-offwhite",
                   isScanning ? "opacity-50 cursor-wait border-graphite/20" : "border-graphite/20 hover:border-graphite/50"
                 )}
               >
                 <input 
                   type="file" 
                   ref={fileInputRef}
                   className="hidden" 
                   onChange={(e) => e.target.files && processFiles(Array.from(e.target.files))}
                   multiple
                 />
                 <div className="space-y-2">
                     <span className="block font-bold text-graphite uppercase text-sm tracking-widest">
                         {isScanning ? "SCANNING STREAM..." : "+ ADD INPUT STREAM"}
                     </span>
                     {!isScanning && <span className="block text-[10px] text-mutedblue font-mono">DRAG & DROP OR CLICK</span>}
                 </div>
              </div>

              {/* Data Table */}
              {streamList.length > 0 && (
                  <div className="bg-surface shadow-sm border border-graphite/10 overflow-hidden">
                      <table className="w-full text-left text-sm">
                          <thead>
                              <tr className="bg-offwhite text-[10px] uppercase font-bold tracking-widest text-mutedblue border-b border-graphite/10">
                                  <th className="p-5 font-bold text-graphite">Artifact Name</th>
                                  <th className="p-5">Size</th>
                                  <th className="p-5">Integrity</th>
                                  <th className="p-5 text-right">Action</th>
                              </tr>
                          </thead>
                          <tbody className="divide-y divide-graphite/5">
                              {streamList.map((group) => {
                                  const isTrusted = group.signerFingerprint && trustedKeys.has(group.signerFingerprint);
                                  
                                  return (
                                      <tr key={group.id} className="group hover:bg-offwhite/50 transition-colors">
                                          <td className="p-5">
                                              <span className="font-mono font-medium text-graphite block">
                                                  {group.filename}
                                              </span>
                                              {!group.isComplete && (
                                                  <span className="text-[10px] text-rust uppercase tracking-wide font-bold mt-1 inline-block">
                                                      [PARTIAL STREAM]
                                                  </span>
                                              )}
                                          </td>
                                          <td className="p-5 font-mono text-mutedblue text-xs">
                                              {(group.originalSize / 1024).toFixed(1)} KB
                                          </td>
                                          <td className="p-5">
                                              {group.trustStatus === 'invalid' ? (
                                                  <span className="text-rust font-bold text-xs uppercase tracking-wide flex items-center gap-2">
                                                      <span className="w-2 h-2 rounded-full bg-rust"></span> Invalid
                                                  </span>
                                              ) : group.signerFingerprint ? (
                                                  <div className="flex flex-col gap-1">
                                                      <span className={cn("text-xs font-bold uppercase tracking-wide flex items-center gap-2", isTrusted ? "text-graphite" : "text-mutedblue")}>
                                                          <span className={cn("w-2 h-2 rounded-full", isTrusted ? "bg-graphite" : "bg-mutedblue")}></span>
                                                          {isTrusted ? "Trusted Identity" : "Unknown Identity"}
                                                      </span>
                                                      <code className="text-[10px] text-mutedblue font-mono bg-offwhite px-1 py-0.5 w-fit">{group.signerFingerprint}</code>
                                                      <button 
                                                        onClick={() => toggleTrust(group.signerFingerprint!)}
                                                        className="text-[10px] underline text-mutedblue hover:text-rust w-fit mt-1 uppercase tracking-wide"
                                                      >
                                                          {isTrusted ? "Revoke Trust" : "Trust Identity"}
                                                      </button>
                                                  </div>
                                              ) : (
                                                  <span className="text-mutedblue font-bold text-xs uppercase tracking-wide flex items-center gap-2">
                                                      <span className="w-2 h-2 rounded-full bg-mutedblue/50"></span> Anonymous
                                                  </span>
                                              )}
                                          </td>
                                          <td className="p-5 text-right">
                                              {group.isComplete ? (
                                                  <button 
                                                    onClick={() => downloadStream(group)}
                                                    className="px-4 py-2 bg-graphite text-white text-xs font-bold uppercase tracking-widest hover:bg-rust transition-colors shadow-sm"
                                                  >
                                                      Download
                                                  </button>
                                              ) : (
                                                  <span className="text-[10px] text-mutedblue font-mono bg-offwhite px-2 py-1 rounded-sm border border-graphite/5">
                                                      {group.partsFound.length}/{group.totalParts} BLKS
                                                  </span>
                                              )}
                                          </td>
                                      </tr>
                                  );
                              })}
                          </tbody>
                      </table>
                  </div>
              )}
          </div>

          {/* Sidebar: Keyring */}
          <div className="space-y-6">
              <div className="p-6 bg-surface border border-graphite/10 shadow-sm h-full">
                  <h4 className="font-bold text-xs mb-6 uppercase tracking-widest text-mutedblue border-b border-graphite/10 pb-2">Trusted Keyring</h4>
                  <div className="space-y-6">
                      <div className="space-y-2">
                          <label className="text-[10px] font-bold uppercase text-graphite">Add Fingerprint</label>
                          <div className="flex gap-2">
                              <input 
                                type="text" 
                                value={newTrustInput}
                                onChange={(e) => setNewTrustInput(e.target.value)}
                                placeholder="HEX ID..."
                                className="w-full text-xs font-mono p-2 border border-graphite/20 focus:border-graphite focus:outline-none bg-offwhite"
                                maxLength={16}
                              />
                              <button 
                                onClick={handleManualTrust}
                                className="bg-graphite text-white px-3 text-xs font-bold uppercase hover:bg-black transition-colors"
                              >
                                  +
                              </button>
                          </div>
                      </div>
                      
                      <div>
                          <label className="text-[10px] font-bold uppercase text-graphite mb-2 block">Active Keys</label>
                          {trustedKeys.size > 0 ? (
                              <ul className="space-y-2">
                                  {Array.from(trustedKeys).map(k => (
                                      <li key={k} className="flex justify-between items-center text-xs font-mono text-mutedblue bg-offwhite p-2 border border-graphite/10 group">
                                          <span>{k}</span>
                                          <button onClick={() => toggleTrust(k)} className="text-rust opacity-0 group-hover:opacity-100 transition-opacity font-bold">×</button>
                                      </li>
                                  ))}
                              </ul>
                          ) : (
                              <p className="text-[10px] text-mutedblue italic bg-offwhite/50 p-2 text-center">Keyring is empty.</p>
                          )}
                      </div>
                  </div>
              </div>
          </div>
      </div>
    </div>
  );
};