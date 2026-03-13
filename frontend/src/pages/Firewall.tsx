import { useState, useEffect } from 'react'
import axios from 'axios'
const API = '/api'

export default function Firewall() {
    const [rules, setRules] = useState<any[]>([])
    const [form, setForm] = useState({ chain: 'INPUT', protocol: 'tcp', source: '0.0.0.0/0', destination: 'any', port: '', action: 'DROP', comment: '' })
    const [simReq, setSimReq] = useState({ src_ip: '10.0.0.1', dst_port: 22, protocol: 'tcp' })
    const [simResult, setSimResult] = useState<any>(null)
    const [cis, setCis] = useState<any>(null)
    const [loading, setLoading] = useState(false)

    const loadRules = async () => {
        try { const r = await axios.get(`${API}/firewall/rules`); setRules(r.data.rules) } catch { }
    }
    const addRule = async () => {
        await axios.post(`${API}/firewall/rules`, form)
        loadRules()
    }
    const simulate = async () => {
        const r = await axios.post(`${API}/firewall/simulate`, simReq)
        setSimResult(r.data)
    }
    const auditCIS = async () => {
        setLoading(true)
        const r = await axios.get(`${API}/firewall/cis-audit`)
        setCis(r.data); setLoading(false)
    }

    useEffect(() => { loadRules() }, [])

    const actionColor: any = { ACCEPT: 'var(--green)', DROP: 'var(--red)', REJECT: 'var(--orange)', LOG: 'var(--cyan)' }

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🔥 Firewall Manager</h2>
                <p>Gestion règles iptables/nftables • CIS Benchmark Audit • Simulation trafic</p>
            </div>

            <div className="grid-2" style={{ marginBottom: 20 }}>
                {/* Add Rule */}
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>➕ Ajouter une règle</div>
                    <div className="form-row">
                        <div className="form-group">
                            <label className="form-label">Chain</label>
                            <select className="form-select" value={form.chain} onChange={e => setForm({ ...form, chain: e.target.value })}>
                                <option>INPUT</option><option>OUTPUT</option><option>FORWARD</option>
                            </select>
                        </div>
                        <div className="form-group">
                            <label className="form-label">Action</label>
                            <select className="form-select" value={form.action} onChange={e => setForm({ ...form, action: e.target.value })}>
                                <option>ACCEPT</option><option>DROP</option><option>REJECT</option><option>LOG</option>
                            </select>
                        </div>
                    </div>
                    <div className="form-row">
                        <div className="form-group">
                            <label className="form-label">Protocole</label>
                            <select className="form-select" value={form.protocol} onChange={e => setForm({ ...form, protocol: e.target.value })}>
                                <option>tcp</option><option>udp</option><option>icmp</option><option>all</option>
                            </select>
                        </div>
                        <div className="form-group">
                            <label className="form-label">Port</label>
                            <input className="form-input" value={form.port} onChange={e => setForm({ ...form, port: e.target.value })} placeholder="22, 80, 443…" />
                        </div>
                    </div>
                    <div className="form-group">
                        <label className="form-label">Source IP</label>
                        <input className="form-input" value={form.source} onChange={e => setForm({ ...form, source: e.target.value })} />
                    </div>
                    <div className="form-group">
                        <label className="form-label">Commentaire</label>
                        <input className="form-input" value={form.comment} onChange={e => setForm({ ...form, comment: e.target.value })} placeholder="Ex: Bloquer telnet" />
                    </div>
                    <div className="flex-row">
                        <button className="btn btn-primary flex-1" onClick={addRule}>➕ Ajouter</button>
                        <button className="btn btn-outline" onClick={loadRules}>🔄 Rafraîchir</button>
                    </div>
                </div>

                {/* Simulation + CIS */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                    <div className="card">
                        <div className="card-title" style={{ marginBottom: 12 }}>🧪 Simulation de trafic</div>
                        <div className="form-row">
                            <div className="form-group">
                                <label className="form-label">IP source</label>
                                <input className="form-input" value={simReq.src_ip} onChange={e => setSimReq({ ...simReq, src_ip: e.target.value })} />
                            </div>
                            <div className="form-group">
                                <label className="form-label">Port dest.</label>
                                <input type="number" className="form-input" value={simReq.dst_port} onChange={e => setSimReq({ ...simReq, dst_port: +e.target.value })} />
                            </div>
                        </div>
                        <button className="btn btn-primary" style={{ width: '100%' }} onClick={simulate}>▶️ Simuler</button>
                        {simResult && (
                            <div className={`alert-box ${simResult.action === 'ACCEPT' ? 'alert-success' : 'alert-error'}`} style={{ marginTop: 12 }}>
                                <strong>{simResult.verdict}</strong> — {simResult.src_ip}:{simResult.dst_port}<br />
                                <small>{simResult.matched_rule?.note || `Règle: ${simResult.matched_rule?.chain} ${simResult.matched_rule?.port}`}</small>
                            </div>
                        )}
                    </div>

                    <div className="card">
                        <div className="card-title" style={{ marginBottom: 12 }}>🏆 CIS Benchmark Audit</div>
                        <button className="btn btn-primary" style={{ width: '100%', marginBottom: 12 }} onClick={auditCIS} disabled={loading}>
                            {loading ? <span className="spinner" /> : '🔍 Lancer l\'audit CIS'}
                        </button>
                        {cis && (
                            <>
                                <div style={{ textAlign: 'center', marginBottom: 12 }}>
                                    <span style={{ fontSize: '2.5rem', fontWeight: 900, color: cis.score >= 80 ? 'var(--green)' : cis.score >= 60 ? 'var(--yellow)' : 'var(--red)' }}>
                                        {cis.grade} ({cis.cis_score}/100)
                                    </span>
                                </div>
                                {cis.findings?.map((f: any, i: number) => (
                                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border)', fontSize: '0.82rem' }}>
                                        <span>{f.title}</span>
                                        <span>{f.status}</span>
                                    </div>
                                ))}
                            </>
                        )}
                    </div>
                </div>
            </div>

            {/* Rules Table */}
            <div className="card">
                <div className="card-title" style={{ marginBottom: 12 }}>📋 Règles actives ({rules.length})</div>
                <div className="table-wrap">
                    <table>
                        <thead><tr><th>CHAIN</th><th>PROTO</th><th>SOURCE</th><th>PORT</th><th>ACTION</th><th>COMMENTAIRE</th><th></th></tr></thead>
                        <tbody>
                            {rules.length === 0 && (
                                <tr><td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 24 }}>
                                    Aucune règle — cliquez "Rafraîchir" ou ajoutez une règle
                                </td></tr>
                            )}
                            {rules.map((r, i) => (
                                <tr key={i}>
                                    <td><code style={{ color: 'var(--cyan)' }}>{r.chain}</code></td>
                                    <td>{r.protocol}</td>
                                    <td style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>{r.source}</td>
                                    <td><code>{r.port || 'any'}</code></td>
                                    <td><span style={{ color: actionColor[r.action], fontWeight: 700 }}>{r.action}</span></td>
                                    <td style={{ color: 'var(--text-secondary)', fontSize: '0.82rem' }}>{r.comment}</td>
                                    <td>
                                        <button className="btn btn-danger btn-sm" onClick={async () => { await axios.delete(`${API}/firewall/rules/${r.id}`); loadRules() }}>🗑️</button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    )
}
