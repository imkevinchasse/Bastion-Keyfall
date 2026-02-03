import React, { useState } from 'react';
import { BastionSession, AppView } from './types';
import { VaultAccess } from './components/Views/VaultAccess';
import { Forge } from './components/Views/Forge';
import { Inspect } from './components/Views/Inspect';
import { Logo } from './components/Logo';
import { cn } from './utils';
import { CryptoService } from './services/cryptoService';

export default function App() {
  const [session, setSession] = useState<BastionSession | null>(null);
  const [currentView, setCurrentView] = useState<AppView>(AppView.ACCESS);

  const handleUnlock = (newSession: BastionSession) => {
    setSession(newSession);
    setCurrentView(AppView.FORGE);
  };

  const handleLogout = () => {
    setSession(null);
    setCurrentView(AppView.ACCESS);
  };

  const handleExportIdentity = async () => {
    if (!session) return;
    try {
      const exportedKey = await CryptoService.exportPublicKey(session.identityKey.publicKey);
      const identityData = {
        publicKey: exportedKey,
        created: Date.now(),
        type: "BES-Identity"
      };
      
      const blob = new Blob([JSON.stringify(identityData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'session-identity.keyfall';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error("Failed to export identity", e);
    }
  };

  return (
    <div className="min-h-screen flex flex-col font-sans bg-offwhite text-graphite selection:bg-rust selection:text-white">
      
      {session && (
        <nav className="bg-surface border-b border-graphite/10 sticky top-0 z-50">
          <div className="max-w-6xl mx-auto px-6 md:px-8">
            <div className="flex justify-between h-20 items-center">
              <div className="flex items-center gap-5 select-none group cursor-default">
                <Logo className="h-8 w-8 text-graphite group-hover:text-rust transition-colors duration-300" />
                <div className="flex flex-col">
                    <span className="font-bold text-lg leading-none tracking-tight text-graphite">BASTION KEYFALL</span>
                    <span className="text-[10px] font-medium uppercase tracking-[0.2em] text-rust mt-1.5">Encrypted Session Active</span>
                </div>
              </div>
              <div className="flex items-center gap-10 text-xs font-bold tracking-widest uppercase">
                <button 
                  onClick={() => setCurrentView(AppView.FORGE)}
                  className={cn(
                    "transition-all duration-200 relative py-2",
                    currentView === AppView.FORGE 
                      ? "text-graphite after:content-[''] after:absolute after:bottom-0 after:left-0 after:w-full after:h-[2px] after:bg-rust" 
                      : "text-mutedblue hover:text-graphite"
                  )}
                >
                  Generator
                </button>
                <button 
                  onClick={() => setCurrentView(AppView.INSPECT)}
                  className={cn(
                    "transition-all duration-200 relative py-2",
                    currentView === AppView.INSPECT 
                      ? "text-graphite after:content-[''] after:absolute after:bottom-0 after:left-0 after:w-full after:h-[2px] after:bg-rust" 
                      : "text-mutedblue hover:text-graphite"
                  )}
                >
                  Receiver
                </button>
                
                <div className="h-6 w-px bg-graphite/10" />
                
                <button 
                  onClick={handleExportIdentity}
                  className="text-mutedblue hover:text-graphite transition-colors"
                  title="Export Identity"
                >
                  Export ID
                </button>

                <button 
                  onClick={handleLogout}
                  className="text-rust hover:text-graphite transition-colors"
                >
                  Close Session
                </button>
              </div>
            </div>
          </div>
        </nav>
      )}

      <main className="flex-1 w-full max-w-6xl mx-auto px-6 md:px-8 py-16 flex flex-col">
        {!session ? (
          <VaultAccess onUnlock={handleUnlock} />
        ) : (
          <div className="flex-1 w-full animate-fade-in">
            {currentView === AppView.FORGE && (
              <Forge session={session} />
            )}
            {currentView === AppView.INSPECT && (
              <Inspect session={session} />
            )}
          </div>
        )}
      </main>
      
    </div>
  );
}