"use client";

import { useState } from "react";
import { Lock, Key, Copy, Check, ShieldCheck, LogOut, Loader2, AlertCircle, RefreshCw, X, Plus, Trash, Eye, EyeOff, Activity } from "lucide-react";

type SecretItem = { name: string; secret_type: string; resource: string | null; created_at: string };
type AuditLogItem = { id: string; ts: string; principal_id: string | null; event_type: string; token_jti: string | null; scope: string | null; resource: string | null; result: string; metadata_json: Record<string, unknown>; };

export default function Home() {
  const [adminToken, setAdminToken] = useState("");
  const [sessionKey, setSessionKey] = useState("");
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [error, setError] = useState("");
  const [showToken, setShowToken] = useState(false);

  const [viewMode, setViewMode] = useState<'secrets' | 'audit'>('secrets');

  const [secrets, setSecrets] = useState<SecretItem[]>([]);
  const [loading, setLoading] = useState(false);
  
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);

  const [selectedSecret, setSelectedSecret] = useState<string | null>(null);
  const [decryptedValue, setDecryptedValue] = useState<string | null>(null);
  const [decrypting, setDecrypting] = useState(false);
  const selectedSecretInfo = secrets.find((secret) => secret.name === selectedSecret) || null;
  
  const [showAddModal, setShowAddModal] = useState(false);
  const [newName, setNewName] = useState("");
  const [newValue, setNewValue] = useState("");

  const [copied, setCopied] = useState(false);

  async function fetchAuditLogs() {
    setLoading(true);
    try {
      const res = await fetch("/v1/audit", { headers: { "X-Admin-Token": adminToken } });
      if (!res.ok) throw new Error("Failed to fetch logs");
      const data = await res.json();
      setAuditLogs(data.logs || []);
    } catch (err: unknown) {
      console.error(err);
      setError("Failed to fetch audit logs");
    } finally {
      setLoading(false);
    }
  }

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setIsLoggingIn(true);
    try {
      const res = await fetch("/v1/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({
          principal_name: `WebSession-${Date.now()}`,
          principal_type: "user",
          allowed_scopes: ["secrets.read"]
        })
      });
      if (!res.ok) {
        const body = await res.json();
        throw new Error(body.detail || "Invalid Admin Token");
      }
      const data = await res.json();
      setSessionKey(data.api_key);
      setIsLoggedIn(true);
      setViewMode('secrets');
      await fetchSecrets();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Invalid Admin Token");
    } finally {
      setIsLoggingIn(false);
    }
  };

  async function fetchSecrets() {
    setLoading(true);
    try {
      const res = await fetch("/v1/secrets", { headers: { "X-Admin-Token": adminToken } });
      if (!res.ok) throw new Error("Failed to fetch secrets");
      const data = await res.json();
      setSecrets(data.secrets);
    } catch (err: unknown) {
      console.error(err);
      setError("Failed to fetch secrets");
    } finally {
      setLoading(false);
    }
  }

  const handleViewSecret = async (secret: SecretItem) => {
    setSelectedSecret(secret.name);
    setDecryptedValue(null);
    setDecrypting(true);
    try {
      const resource = secret.resource || "*";
      const tokenRes = await fetch("/v1/token", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Authorization": `Bearer ${sessionKey}` },
        body: JSON.stringify({ aud: "aegis", scopes: ["secrets.read"], resource, ttl_seconds: 60 })
      });
      if (!tokenRes.ok) {
        const errData = await tokenRes.json();
        throw new Error(errData.detail || "Failed to mint access token");
      }
      const tokenData = await tokenRes.json();
      
      const secRes = await fetch(`/v1/secrets/${encodeURIComponent(secret.name)}`, {
        headers: { "Authorization": `Bearer ${tokenData.access_token}` }
      });
      if (!secRes.ok) {
        const errData = await secRes.json();
        throw new Error(errData.detail || "Failed to decrypt secret");
      }
      const secData = await secRes.json();
      setDecryptedValue(secData.value);
    } catch (err: unknown) {
      console.error(err);
      alert(err instanceof Error ? err.message : "Failed to decrypt secret");
    } finally {
      setDecrypting(false);
    }
  };

  const handleAddSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch("/v1/secrets", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
        body: JSON.stringify({ name: newName, value: newValue, secret_type: "string", resource: "*" })
      });
      if (!res.ok) {
        const body = await res.json();
        throw new Error(body.detail || "Failed to add secret");
      }
      setNewName("");
      setNewValue("");
      setShowAddModal(false);
      fetchSecrets();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : "Failed to add secret");
    }
  };

  const handleDeleteSecret = async (name: string) => {
    if (!confirm(`Are you sure you want to delete ${name}?`)) return;
    try {
      const res = await fetch(`/v1/secrets/${name}`, {
        method: "DELETE",
        headers: { "X-Admin-Token": adminToken }
      });
      if (!res.ok) throw new Error("Failed to delete secret");
      if (selectedSecret === name) {
        setSelectedSecret(null);
        setDecryptedValue(null);
      }
      fetchSecrets();
    } catch {
      alert("Failed to delete secret");
    }
  };

  const copyToClipboard = () => {
    if (decryptedValue) {
      navigator.clipboard.writeText(decryptedValue);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  if (!isLoggedIn) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#0a0a0a] relative overflow-hidden font-sans">
        {/* Background Gradients */}
        <div className="absolute top-0 left-0 w-full h-full overflow-hidden pointer-events-none">
          <div className="absolute -top-[20%] -left-[10%] w-[50%] h-[50%] bg-indigo-600/10 blur-[120px] rounded-full mix-blend-screen" />
          <div className="absolute top-[60%] -right-[10%] w-[40%] h-[60%] bg-blue-600/10 blur-[120px] rounded-full mix-blend-screen" />
        </div>
        
        {/* Main Card */}
        <div className="w-full max-w-md relative z-10 p-4 animate-in fade-in zoom-in-95 duration-500">
          
          <div className="flex justify-center mb-8">
            <div className="w-16 h-16 bg-gradient-to-br from-[#1c1c1e] to-[#0a0a0a] rounded-[1.25rem] border border-white/10 shadow-2xl flex items-center justify-center relative group">
                <div className="absolute inset-0 bg-indigo-500/20 rounded-[1.25rem] blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-700" />
                <ShieldCheck className="w-8 h-8 text-indigo-400 drop-shadow-[0_0_15px_rgba(129,140,248,0.5)]" />
            </div>
          </div>

          <div className="bg-[#121212] border border-white/10 rounded-3xl p-8 shadow-2xl shadow-black/80 relative overflow-hidden">
            {/* Subtle card highlight */}
            <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent" />

            <div className="text-center mb-8">
              <h1 className="text-2xl font-semibold text-white tracking-tight mb-2">Unlock Vault</h1>
              <p className="text-sm text-white/50">Enter your Admin Token to access Aegis</p>
            </div>

            <form onSubmit={handleLogin} className="space-y-6">
              <div className="relative group">
                <div className="absolute left-4 top-3.5 flex items-center justify-center text-white/30 group-focus-within:text-indigo-400 transition-colors">
                  <Key className="w-5 h-5" />
                </div>
                <input
                  type={showToken ? "text" : "password"}
                  value={adminToken}
                  onChange={(e) => setAdminToken(e.target.value)}
                  className="w-full bg-[#1c1c1e] border-2 border-transparent focus:border-indigo-500/50 rounded-2xl px-4 py-3.5 pl-12 pr-12 text-white placeholder-white/30 focus:outline-none transition-all duration-300 shadow-inner"
                  placeholder="Master Token"
                  required
                  autoFocus
                />
                <button
                  type="button"
                  onClick={() => setShowToken(!showToken)}
                  className="absolute right-4 top-3.5 text-white/30 hover:text-white/70 transition-colors"
                >
                  {showToken ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                </button>
              </div>

              {error && (
                <div className="flex items-center gap-2 text-rose-400 bg-rose-500/10 p-3 rounded-xl border border-rose-500/20 animate-in slide-in-from-top-1">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span className="text-sm font-medium">{error}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={isLoggingIn || !adminToken}
                className="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-medium rounded-2xl px-4 py-3.5 transition-all duration-300 flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed shadow-[0_0_20px_rgba(79,70,229,0.2)] hover:shadow-[0_0_30px_rgba(79,70,229,0.4)]"
              >
                {isLoggingIn ? (
                  <Loader2 className="w-5 h-5 animate-spin" />
                ) : (
                  <>
                    <span>Unlock</span>
                    <Lock className="w-4 h-4 opacity-70" />
                  </>
                )}
              </button>
            </form>
          </div>

          <p className="text-center text-xs font-medium text-white/30 mt-8 flex items-center justify-center gap-1.5">
             <ShieldCheck className="w-3.5 h-3.5 bg-white/5 rounded p-0.5" /> End-to-end encrypted vault
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-[#050505] text-white overflow-hidden selection:bg-indigo-500/30">
      <div className="absolute top-0 inset-x-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent" />
      
      {/* Sidebar */}
      <div className="w-80 border-r border-white/10 bg-black/40 backdrop-blur-xl flex flex-col z-10">
        <div className="p-6 border-b border-white/10 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-indigo-500 to-purple-500 flex items-center justify-center">
              <ShieldCheck className="text-white w-4 h-4" />
            </div>
            <span className="font-medium text-white/90">Aegis Vault</span>
          </div>
          <button onClick={() => { setIsLoggedIn(false); setAdminToken(""); }} className="text-white/40 hover:text-white/90 transition-colors">
            <LogOut className="w-4 h-4" />
          </button>
        </div>
        
        <div className="p-4 space-y-2 border-b border-white/10">
           <button
             onClick={() => { setViewMode('secrets'); fetchSecrets(); }}
             className={`w-full flex items-center gap-3 p-3 rounded-xl transition-all ${viewMode === 'secrets' ? 'bg-indigo-500/20 text-indigo-300' : 'hover:bg-white/5 text-white/50'}`}
           >
             <Key className="w-5 h-5" />
             <span className="font-medium text-sm">Secrets Vault</span>
           </button>
           <button
             onClick={() => { setViewMode('audit'); fetchAuditLogs(); }}
             className={`w-full flex items-center gap-3 p-3 rounded-xl transition-all ${viewMode === 'audit' ? 'bg-indigo-500/20 text-indigo-300' : 'hover:bg-white/5 text-white/50'}`}
           >
             <Activity className="w-5 h-5" />
             <span className="font-medium text-sm">Audit Logs</span>
           </button>
        </div>

        {viewMode === 'secrets' && (
          <div className="flex-1 overflow-y-auto p-4 space-y-1">
            <div className="flex items-center justify-between mb-4 px-2">
              <span className="text-xs font-medium text-white/40 uppercase tracking-wider">All Secrets</span>
              <button onClick={fetchSecrets} className="text-white/40 hover:text-white transition-colors" title="Refresh">
                <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
          
          {secrets.map(s => (
            <button
              key={s.name}
              onClick={() => handleViewSecret(s)}
              className={`w-full flex items-center justify-between p-3 rounded-xl transition-all group ${selectedSecret === s.name ? 'bg-indigo-500/10 text-indigo-300' : 'hover:bg-white/5 text-white/70'}`}
            >
              <div className="flex items-center gap-3 truncate">
                <Key className={`w-4 h-4 ${selectedSecret === s.name ? 'text-indigo-400' : 'text-white/30 group-hover:text-white/50'}`} />
                <span className="truncate text-sm">{s.name}</span>
              </div>
            </button>
          ))}
          {secrets.length === 0 && !loading && (
            <div className="text-center py-8 text-white/30 text-sm">No secrets found</div>
          )}
          </div>
        )}

        {viewMode === 'audit' && (
          <div className="flex-1 overflow-y-auto p-4 space-y-1 relative">
            <div className="flex items-center justify-between mb-4 px-2">
              <span className="text-xs font-medium text-white/40 uppercase tracking-wider">Latest Events</span>
              <button onClick={fetchAuditLogs} className="text-white/40 hover:text-white transition-colors" title="Refresh">
                <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>
            {auditLogs.slice(0, 10).map(log => (
              <div key={log.id} className="p-3 text-xs bg-white/5 rounded-xl text-white/60 mb-2 truncate border border-white/10 shadow-sm">
                <span className={`font-semibold mr-2 uppercase tracking-wide ${log.result === 'ok' ? 'text-emerald-400' : 'text-rose-400'}`}>{log.event_type}</span>
                {new Date(log.ts).toLocaleTimeString()}
              </div>
            ))}
          </div>
        )}

        {viewMode === 'secrets' && (
          <div className="p-4 border-t border-white/10">
            <button 
              onClick={() => setShowAddModal(true)}
              className="w-full flex items-center justify-center gap-2 bg-indigo-500 hover:bg-indigo-600 text-white p-3 rounded-xl transition-colors font-medium text-sm shadow-lg shadow-indigo-500/20"
            >
              <Plus className="w-4 h-4" /> New Secret
            </button>
          </div>
        )}
      </div>

      {/* Main Content */}
      <div className="flex-1 flex flex-col relative">
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] bg-indigo-500/10 rounded-full blur-[100px] -z-10 pointer-events-none" />
        
        {viewMode === 'audit' ? (
          <div className="flex-1 p-12 max-w-5xl mx-auto w-full animate-in fade-in duration-300 flex flex-col">
            <div className="mb-10">
              <h2 className="text-3xl font-semibold mb-2">Audit Logs</h2>
              <div className="flex items-center gap-4 text-sm text-white/40">
                <span className="flex items-center gap-1.5"><ShieldCheck className="w-4 h-4" /> Immutable Record</span>
                <span>•</span>
                <span>Max 100 entries shown</span>
              </div>
            </div>

            <div className="glass-panel rounded-3xl overflow-hidden flex-1 flex flex-col max-h-[80vh]">
              <div className="grid grid-cols-5 gap-4 p-5 bg-white/5 border-b border-white/10 text-xs font-semibold uppercase tracking-wider text-white/50">
                <div className="col-span-1">Timestamp</div>
                <div className="col-span-1">Event Type</div>
                <div className="col-span-1">Result</div>
                <div className="col-span-2">Context</div>
              </div>
              <div className="overflow-y-auto flex-1 p-2 space-y-1">
                {auditLogs.map(log => (
                  <div key={log.id} className="grid grid-cols-5 gap-4 p-4 hover:bg-white/5 rounded-xl transition-colors items-center text-sm">
                    <div className="col-span-1 text-white/60 font-mono text-xs">
                      {new Date(log.ts).toLocaleString()}
                    </div>
                    <div className="col-span-1">
                      <span className="bg-white/10 border border-white/10 px-2.5 py-1 rounded-md text-white/80 font-medium whitespace-nowrap">
                        {log.event_type}
                      </span>
                    </div>
                    <div className="col-span-1">
                      <span className={`px-2.5 py-1 rounded-md font-medium text-xs border uppercase tracking-wider ${log.result === 'ok' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-rose-500/10 text-rose-400 border-rose-500/20'}`}>
                        {log.result}
                      </span>
                    </div>
                    <div className="col-span-2 flex flex-col gap-1">
                      {log.principal_id && <span className="text-white/40 text-xs truncate">Principal: <span className="font-mono text-white/60">{log.principal_id}</span></span>}
                      {log.resource && <span className="text-white/40 text-xs truncate">Resource: <span className="font-mono text-white/60">{log.resource}</span></span>}
                      {Object.keys(log.metadata_json || {}).length > 0 && (
                        <code className="text-[10px] text-white/40 bg-black/40 border border-white/5 p-2 rounded-lg mt-1 whitespace-pre-wrap break-all">
                          {JSON.stringify(log.metadata_json, null, 2)}
                        </code>
                      )}
                    </div>
                  </div>
                ))}
                {auditLogs.length === 0 && !loading && (
                    <div className="p-12 text-center text-white/30 text-sm">No audit logs found.</div>
                )}
              </div>
            </div>
          </div>
        ) : selectedSecret ? (
          <div className="flex-1 p-12 max-w-4xl mx-auto w-full animate-in fade-in duration-300">
            <div className="flex items-start justify-between mb-12">
              <div>
                <h2 className="text-3xl font-semibold mb-2">{selectedSecret}</h2>
                <div className="flex items-center gap-4 text-sm text-white/40">
                  <span className="flex items-center gap-1.5"><ShieldCheck className="w-4 h-4" /> Protected by Aegis</span>
                  <span>•</span>
                  <span>Resource: {selectedSecretInfo?.resource || "Unbounded"}</span>
                </div>
              </div>
              <button onClick={() => handleDeleteSecret(selectedSecret)} className="text-white/30 hover:text-rose-400 bg-white/5 hover:bg-rose-500/10 p-2.5 rounded-xl transition-colors">
                <Trash className="w-5 h-5" />
              </button>
            </div>

            <div className="glass-panel p-8 rounded-3xl space-y-6">
              <div className="flex items-center justify-between mb-2">
                <label className="text-sm font-medium text-white/50 uppercase tracking-wider">Secret Value</label>
                <div className="flex items-center gap-2">
                  <button onClick={copyToClipboard} className="text-white/40 hover:text-white p-2 hover:bg-white/10 rounded-lg transition-colors flex items-center gap-2 text-sm">
                    {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
              
              <div className="relative group">
                <div className="absolute -inset-0.5 bg-gradient-to-r from-indigo-500/50 to-purple-500/50 rounded-2xl blur opacity-20 group-hover:opacity-40 transition duration-500"></div>
                <div className="relative bg-[#0a0a0a] border border-white/10 rounded-2xl p-6 font-mono text-lg break-all flex items-center justify-between min-h-[80px]">
                  {decrypting ? (
                    <div className="flex items-center gap-3 text-indigo-400">
                      <Loader2 className="w-5 h-5 animate-spin" />
                      <span className="text-sm">Minting access token & decrypting...</span>
                    </div>
                  ) : (
                    <span>{decryptedValue}</span>
                  )}
                </div>
              </div>
            </div>
            
            <div className="mt-8 glass-panel p-6 rounded-2xl flex items-start gap-4">
              <ShieldCheck className="w-6 h-6 text-indigo-400 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <p className="font-medium text-white/90">Audit Logging Enabled</p>
                <p className="text-sm text-white/50 leading-relaxed">This view action automatically minted a short-lived scoped token from your session key. An audit event `secret.accessed` has been securely logged by the backend.</p>
              </div>
            </div>
            
          </div>
        ) : (
          <div className="flex-1 flex flex-col items-center justify-center text-white/30">
            <div className="w-24 h-24 rounded-full bg-white/5 flex items-center justify-center mb-6">
              <Lock className="w-10 h-10 opacity-50" />
            </div>
            <p className="text-lg font-medium">Select a secret to view</p>
          </div>
        )}
      </div>

      {showAddModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 animate-in fade-in duration-200">
          <div className="glass-panel w-full max-w-md rounded-3xl p-8 relative animate-in zoom-in-95 duration-300">
            <button onClick={() => setShowAddModal(false)} className="absolute top-6 right-6 text-white/40 hover:text-white">
              <X className="w-5 h-5" />
            </button>
            <h2 className="text-xl font-semibold mb-6">Add New Secret</h2>
            <form onSubmit={handleAddSecret} className="space-y-5">
              <div className="space-y-2">
                <label className="text-sm font-medium text-white/70">Secret Name</label>
                <input
                  type="text"
                  required
                  value={newName}
                  onChange={e => setNewName(e.target.value)}
                  className="w-full bg-black/50 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-white/30 focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                  placeholder="e.g. prod-db-password"
                />
              </div>
              <div className="space-y-2">
                <label className="text-sm font-medium text-white/70">Secret Value</label>
                <textarea
                  required
                  value={newValue}
                  onChange={e => setNewValue(e.target.value)}
                  className="w-full bg-black/50 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-white/30 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 min-h-[120px]"
                  placeholder="Super secret string..."
                />
              </div>
              <div className="pt-2">
                <button type="submit" className="w-full bg-indigo-500 hover:bg-indigo-600 text-white font-medium rounded-xl px-4 py-3 transition-colors shadow-lg shadow-indigo-500/20">
                  Save Secret
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
