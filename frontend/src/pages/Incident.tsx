import { useState } from 'react'
import axios from 'axios'
const API = '/api'

export default function Incident() {
    const [tab, setTab] = useState<'list' | 'create' | 'playbook' | 'mitre'>('list')
    const [attack_type, setAttackType] = useState('ransomware')
    const [playbook, setPlaybook] = useState<any>(null)
    const [mitre, setMitre] = useState<any>(null)
    const [form, setForm] = useState({ title: '', severity: 'high', attack_type: 'ransomware', description: '' })
    const [created, setCreated] = useState(false)
    const [incidents, setIncidents] = useState([
        { title: 'Brute Force SSH - srv-web01', severity: 'high', status: 'open', attack_type: 'bruteforce', created_at: '2026-02-26' },
        { title: 'URL phishing campagne banque', severity: 'critical', status: 'investigating', attack_type: 'phishing', created_at: '2026-02-25' },
        { title: 'Ransomware détecté - poste RH', severity: 'critical', status: 'contained', attack_type: 'ransomware', created_at: '2026-02-24' },
    ])

    const loadPlaybook = async () => {
        const r = await axios.get(`${API}/incident/playbook/${attack_type}`)
        setPlaybook(r.data)
    }
    const loadMitre = async () => {
        const r = await axios.get(`${API}/incident/mitre/tactics`)
        setMitre(r.data)
    }
    const createIncident = async () => {
        await axios.post(`${API}/incident/create`, form)
        setCreated(true)
        setIncidents(i => [{ ...form, status: 'open', created_at: new Date().toISOString().substring(0, 10) }, ...i])
    }

    const sevColors: any = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low' }
    const statusColors: any = { open: 'var(--red)', investigating: 'var(--yellow)', contained: 'var(--cyan)', resolved: 'var(--green)' }

    return (
        <div className="fade-in">
            <div className="page-header">
                <h2>🛡️ Incident Response</h2>
                <p>MITRE ATT&CK Navigator • Playbooks NIST 800-61 • Gestion d'incidents</p>
            </div>

            <div style={{ display: 'flex', gap: 8, marginBottom: 20, flexWrap: 'wrap' }}>
                {[['list', '📋 Incidents'], ['create', '➕ Créer'], ['playbook', '📖 Playbooks'], ['mitre', '🗺️ MITRE ATT&CK']].map(([t, l]) => (
                    <button key={t} className={`btn ${tab === t ? 'btn-primary' : 'btn-outline'}`}
                        onClick={() => { setTab(t as any); if (t === 'mitre') loadMitre() }}>{l}</button>
                ))}
            </div>

            {tab === 'list' && (
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>📋 Incidents actifs</div>
                    <div className="table-wrap">
                        <table>
                            <thead><tr><th>TITRE</th><th>SÉVÉRITÉ</th><th>TYPE</th><th>STATUT</th><th>DATE</th></tr></thead>
                            <tbody>
                                {incidents.map((inc, i) => (
                                    <tr key={i}>
                                        <td style={{ fontWeight: 500 }}>{inc.title}</td>
                                        <td><span className={`badge ${sevColors[inc.severity]}`}>{inc.severity}</span></td>
                                        <td><span className="badge badge-info">{inc.attack_type}</span></td>
                                        <td><span style={{ color: statusColors[inc.status], fontWeight: 700 }}>●</span> {inc.status}</td>
                                        <td style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>{inc.created_at}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            )}

            {tab === 'create' && (
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>➕ Déclarer un incident</div>
                    {created && <div className="alert-box alert-success">✅ Incident créé avec succès</div>}
                    <div className="form-group">
                        <label className="form-label">Titre</label>
                        <input className="form-input" value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} placeholder="Ex: Ransomware détecté - srv-db01" />
                    </div>
                    <div className="form-row">
                        <div className="form-group">
                            <label className="form-label">Sévérité</label>
                            <select className="form-select" value={form.severity} onChange={e => setForm({ ...form, severity: e.target.value })}>
                                <option value="critical">🔴 Critical</option><option value="high">🟠 High</option>
                                <option value="medium">🟡 Medium</option><option value="low">🟢 Low</option>
                            </select>
                        </div>
                        <div className="form-group">
                            <label className="form-label">Type d'attaque</label>
                            <select className="form-select" value={form.attack_type} onChange={e => setForm({ ...form, attack_type: e.target.value })}>
                                <option value="ransomware">Ransomware</option><option value="phishing">Phishing</option>
                                <option value="bruteforce">Brute Force</option><option value="apt">APT</option>
                                <option value="dos">DoS/DDoS</option><option value="insider">Insider Threat</option>
                            </select>
                        </div>
                    </div>
                    <div className="form-group">
                        <label className="form-label">Description</label>
                        <textarea className="form-textarea" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} placeholder="Décrivez l'incident…" />
                    </div>
                    <button className="btn btn-primary" style={{ width: '100%' }} onClick={createIncident}>Créer l'incident</button>
                </div>
            )}

            {tab === 'playbook' && (
                <div>
                    <div className="card" style={{ marginBottom: 16 }}>
                        <div className="flex-row">
                            <select className="form-select flex-1" value={attack_type} onChange={e => setAttackType(e.target.value)}>
                                <option value="ransomware">🦠 Ransomware</option>
                                <option value="phishing">🎣 Phishing</option>
                                <option value="bruteforce">🔓 Brute Force</option>
                            </select>
                            <button className="btn btn-primary" onClick={loadPlaybook}>📖 Charger le playbook</button>
                        </div>
                    </div>
                    {playbook && (
                        <div className="fade-in card">
                            <div className="card-title" style={{ marginBottom: 12 }}>{playbook.playbook.name}</div>
                            <div className="alert-box alert-info" style={{ marginBottom: 16 }}><strong>NIST 800-61:</strong> {playbook.playbook.nist_phase}</div>
                            {playbook.playbook.steps.map((s: any) => (
                                <div key={s.order} style={{ display: 'flex', gap: 12, marginBottom: 12, padding: 12, background: 'var(--bg-secondary)', borderRadius: 8 }}>
                                    <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'var(--accent)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontWeight: 800, flexShrink: 0 }}>{s.order}</div>
                                    <div style={{ flex: 1 }}>
                                        <div style={{ fontWeight: 600 }}>{s.action}</div>
                                        <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
                                            <span className={`badge ${s.priority === 'CRITIQUE' ? 'badge-critical' : 'badge-high'}`}>{s.priority}</span>
                                            <span className="badge badge-info">⏱️ {s.time}</span>
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            )}

            {tab === 'mitre' && mitre && (
                <div className="card">
                    <div className="card-title" style={{ marginBottom: 16 }}>🗺️ MITRE ATT&CK Framework v14</div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(250px,1fr))', gap: 12 }}>
                        {Object.entries(mitre.tactics || {}).map(([id, tactic]: any) => (
                            <div key={id} style={{ background: 'var(--bg-secondary)', borderRadius: 8, padding: 14, borderLeft: '3px solid var(--accent)' }}>
                                <div style={{ fontFamily: 'monospace', fontSize: '0.75rem', color: 'var(--accent)', marginBottom: 4 }}>{id}</div>
                                <div style={{ fontWeight: 700, marginBottom: 8 }}>{tactic.name}</div>
                                {tactic.techniques.map((t: string) => (
                                    <div key={t} style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', padding: '3px 0', borderBottom: '1px solid rgba(51,65,85,0.5)' }}>• {t}</div>
                                ))}
                            </div>
                        ))}
                    </div>
                    <a href="https://attack.mitre.org/" target="_blank" rel="noopener" className="btn btn-outline" style={{ marginTop: 16 }}>
                        🌐 MITRE ATT&CK Navigator →
                    </a>
                </div>
            )}
        </div>
    )
}
