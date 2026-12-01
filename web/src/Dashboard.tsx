import { useEffect, useState } from 'react';
import { ArrowUpRight, RefreshCw, Trash2 } from 'lucide-react';
import { api } from './api';
import type { Dashboard, Hit } from './types';
import { DataTable, Empty, Feedback, PageTitle, date } from './ui';

export default function DashboardPage({ refreshKey }: { refreshKey: number }) {
  const [data, setData] = useState<Dashboard | null>(null);
  const [hits, setHits] = useState<Hit[]>([]);
  const [error, setError] = useState('');
  const load = async () => {
    setError('');
    try { const [dashboard, library] = await Promise.all([api<Dashboard>('/api/dashboard'), api<Hit[]>('/api/hits')]); setData(dashboard); setHits(library.slice(0, 8)); } catch (reason) { setError(reason instanceof Error ? reason.message : 'Chargement impossible'); }
  };
  useEffect(() => { void load(); }, [refreshKey]);
  const purger = async () => { if (!confirm('Vider la bibliothèque de preuves ? Les envois restent dans le journal.')) return; try { await api('/api/hits', { method: 'DELETE' }); await load(); } catch (reason) { setError(reason instanceof Error ? reason.message : 'Purge impossible'); } };
  const metrics = data?.metrics || {};
  const chiffres = [['01', 'listes', metrics.lists], ['02', 'scans', metrics.scans], ['03', 'expositions', metrics.hits], ['04', 'files actives', metrics.active]];
  return <section><PageTitle eyebrow="CENTRE DE CONTRÔLE" title="Surface observée" description="Périmètre déclaré, files d’exécution et dernières preuves rédigées." action={<button className="secondary" onClick={() => void load()}><RefreshCw size={16} />Actualiser</button>} />
    <Feedback message={error} kind="error" />
    <div className="hero-band">
      <div className="hero-scope"><span className="eyebrow">PÉRIMÈTRE</span><strong>{data?.scope || 'chargement…'}</strong></div>
      <div><span className="eyebrow">CRÉDITS</span><strong>{data?.credits_remaining === -1 ? 'admin illimité' : `${data?.credits_remaining ?? 0} / ${data?.daily_limit ?? 0}`}</strong></div>
      <div><span className="eyebrow">ORDONNANCEUR</span><strong>{data?.queue_depth ?? 0} en attente</strong></div>
      <a className="secondary button-link" href="#scans">Nouveau scan <ArrowUpRight size={16} /></a>
    </div>
    <div className="metric-grid">{chiffres.map(([index, label, value]) => <div className="metric" key={String(label)}><span className="metric-index">{index}</span><span>{label}</span><strong>{value ?? 0}</strong><small>état courant</small></div>)}</div>
    <div className="section-heading"><h2>Dernières preuves rédigées</h2><div className="button-row"><button className="secondary" onClick={() => void purger()}><Trash2 size={16} />Vider</button><a href="#hits">Bibliothèque complète</a></div></div>
    {hits.length === 0 ? <Empty>Aucune exposition enregistrée. Lancez un scan sur une liste autorisée.</Empty> : <DataTable label="Dernières expositions" headers={['Hôte', 'Exposition', 'Service', 'Preuve', 'Priorité', 'Vu']}>{hits.map((hit) => <tr key={hit.id}><td className="mono truncate">{hit.host}</td><td>{hit.vuln}</td><td><span className="tag">{hit.service}</span></td><td className="mono redacted truncate">{hit.secret_redacted}</td><td><span className="priority-bar"><span style={{ width: `${hit.cash_score}%` }} /></span>{hit.cash_score}/100</td><td>{date(hit.last_seen)}</td></tr>)}</DataTable>}
  </section>;
}
