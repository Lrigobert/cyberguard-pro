import { useState, useRef } from 'react'
import axios from 'axios'
const API = '/api'

export default function Stego() {
    const [file, setFile] = useState<File | null>(null)
    const [message, setMessage] = useState('Message secret RSSI - CyberGuard Pro')
    const [tab, setTab] = useState<'encode' | 'decode' | 'detect'>('detect')
    const [loading, setLoading] = useState(false)
    const [result, setResult] = useState<any>(null)
    const inputRef = useRef<HTMLInputElement>(null)

    const submit = async () => {
        if (!file) return
        setLoading(true); setResult(null)
        const fd = new FormData()
        fd.append('file', file)
        if (tab === 'encode') fd.append('message', message)
        try {
            const r = await axios.post(`${API}/stego/${tab}`, fd, { headers: { 'Content-Type': 'multipart/form-data' } })
            setResult(r.data)
        } catch (e: any) {
            setResult({ error: e.response?.data?.detail || 'Erreur' })
        }
        setLoading(false)
    }

    const entropy = result?.entropy_analysis || result?.entropy_before
    const entropyPct = entropy ? (entropy.entropy / 8 * 100) : 0

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🖼️ Steganography Lab</h2>
                <p>LSB Encode/Decode • Analyse d'entropie de Shannon • Détection statistique</p>
            </div>

            <div className="card" style={{ marginBottom: 20 }}>
                <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
                    {([['detect', '🔍 Détecter'], ['encode', '🔐 Cacher'], ['decode', '🔓 Extraire']] as const).map(([t, l]) => (
                        <button key={t} className={`btn ${tab === t ? 'btn-primary' : 'btn-outline'}`} onClick={() => setTab(t)}>{l}</button>
                    ))}
                </div>

                {/* File Drop */}
                <div style={{ border: '2px dashed var(--border)', borderRadius: 10, padding: 32, textAlign: 'center', cursor: 'pointer', transition: 'border-color 0.2s' }}
                    onClick={() => inputRef.current?.click()}
                    onDragOver={e => e.preventDefault()}
                    onDrop={e => { e.preventDefault(); const f = e.dataTransfer.files[0]; if (f) setFile(f) }}>
                    <input ref={inputRef} type="file" accept="image/*" hidden onChange={e => setFile(e.target.files?.[0] || null)} />
                    {file ? (
                        <div>
                            <div style={{ fontSize: '2rem' }}>🖼️</div>
                            <div style={{ fontWeight: 600 }}>{file.name}</div>
                            <div style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>{(file.size / 1024).toFixed(1)} KB</div>
                        </div>
                    ) : (
                        <div>
                            <div style={{ fontSize: '2.5rem', marginBottom: 8 }}>📁</div>
                            <div style={{ fontWeight: 600 }}>Glissez une image ici</div>
                            <div style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>PNG, JPG, BMP supportés</div>
                        </div>
                    )}
                </div>

                {tab === 'encode' && (
                    <div className="form-group" style={{ marginTop: 16 }}>
                        <label className="form-label">Message à cacher</label>
                        <input className="form-input" value={message} onChange={e => setMessage(e.target.value)} />
                    </div>
                )}

                <button className="btn btn-primary" style={{ width: '100%', marginTop: 16 }} onClick={submit} disabled={loading || !file}>
                    {loading ? <span className="spinner" /> : (tab === 'encode' ? '🔐 Encoder le message' : (tab === 'decode' ? '🔓 Décoder' : '🔍 Analyser l\'image'))}
                </button>
            </div>

            {result?.error && <div className="alert-box alert-error">{result.error}</div>}

            {result && !result.error && (
                <div className="fade-in">
                    {/* Verdict */}
                    {result.verdict && (
                        <div className={`alert-box ${result.verdict.includes('🔴') ? 'alert-error' : 'alert-success'}`} style={{ fontSize: '1rem', fontWeight: 700 }}>
                            {result.verdict}
                        </div>
                    )}

                    {/* Hidden message */}
                    {result.hidden_message && (
                        <div className="card" style={{ marginBottom: 16 }}>
                            <div className="card-title" style={{ marginBottom: 12 }}>💬 Message extrait</div>
                            <div style={{ background: 'var(--bg-secondary)', padding: 16, borderRadius: 8, fontFamily: 'monospace', fontSize: '0.9rem', wordBreak: 'break-all' }}>
                                {result.hidden_message || '(Aucun message)'}
                            </div>
                        </div>
                    )}

                    {/* Entropy */}
                    {(result.entropy_analysis || result.entropy_before) && (
                        <div className="card">
                            <div className="card-title" style={{ marginBottom: 12 }}>📊 Analyse d'Entropie de Shannon</div>
                            <div className="grid-2">
                                <div>
                                    <div className="form-label">Entropie mesurée</div>
                                    <div style={{ fontSize: '2rem', fontWeight: 800 }}>{entropy?.entropy} <small style={{ fontSize: '0.8rem' }}>/ 8.0 bits</small></div>
                                    <div className="score-bar">
                                        <div className="score-fill" style={{ width: `${entropyPct}%`, background: entropy?.anomaly_detected ? 'var(--red)' : 'var(--green)' }} />
                                    </div>
                                    <div style={{ marginTop: 8, fontSize: '0.875rem' }}>{entropy?.interpretation}</div>
                                </div>
                                {result.chi_square_test && (
                                    <div>
                                        <div className="form-label">Test Chi-Carré</div>
                                        <div style={{ fontWeight: 700 }}>{result.chi_square_test.result}</div>
                                        <div style={{ color: 'var(--text-secondary)' }}>Confiance: {result.chi_square_test.confidence}</div>
                                        {result.tools_recommended?.length > 0 && (
                                            <div style={{ marginTop: 12 }}>
                                                <div className="form-label">Outils recommandés</div>
                                                {result.tools_recommended.map((t: string) => (
                                                    <span key={t} className="badge badge-info" style={{ marginRight: 6 }}>{t}</span>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                )}
                            </div>
                            {result.entropy_after && (
                                <div className="alert-box alert-info" style={{ marginTop: 12 }}>
                                    Entropie avant: <strong>{result.entropy_before?.entropy}</strong> → après encodage: <strong>{result.entropy_after?.entropy}</strong> (variation détectable: {(result.entropy_after.entropy - result.entropy_before.entropy).toFixed(4)} bits)
                                </div>
                            )}
                        </div>
                    )}
                </div>
            )}
        </div>
    )
}
