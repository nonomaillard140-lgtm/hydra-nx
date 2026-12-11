import { useEffect, useState } from 'react';
import { Copy, Download, FileUp, Search, Send, ShieldCheck, Trash2, X } from 'lucide-react';
import { APIError, api } from './api';
import type { Hit } from './types';
import { DataTable, Empty, Field, PageTitle, date } from './ui';

type Addon = { name: string; category: string; description: string };

const statuts = ['detected', 'detected_unvalidated', 'invalid', 'invalid_local', 'valid', 'review', 'rejected', 'plausible', 'dead'];

export function HitsPage() {
  const [hits, setHits] = useState<Hit[]>([]); const [selection, setSelection] = useState<Hit | null>(null); const [envoi, setEnvoi] = useState(false); const [feedback, setFeedback] = useState(''); const [busy, setBusy] = useState(false); const [query, setQuery] = useState(''); const [service, setService] = useState(''); const [status, setStatus] = useState(''); const [error, setError] = useState(''); const [lienMailer, setLienMailer] = useState(''); const [envoiMailer, setEnvoiMailer] = useState(false); const [conflit, setConflit] = useState(false); const [adresseTest, setAdresseTest] = useState('');
  const load = async (filters = '') => { try { setHits(await api<Hit[]>(`/api/hits${filters}`)); setError(''); } catch (reason) { setError(reason instanceof Error ? reason.message : 'Chargement impossible'); } };
  useEffect(() => { void load(); }, []);
  useEffect(() => { api<{ adresse: string }>('/api/settings/mailer').then((data) => setAdresseTest(data.adresse)).catch(() => undefined); }, []);
  const submit = (event: React.FormEvent<HTMLFormElement>) => { event.preventDefault(); const params = new URLSearchParams(); if (query) params.set('q', query); if (service) params.set('service', service); if (status) params.set('status', status); setSelection(null); void load(`?${params}`); };
  const copier = async () => { if (!selection) return; try { await navigator.clipboard.writeText(`${selection.host}${selection.path} ${selection.secret_redacted}`); setFeedback('Preuve copiée'); } catch { setFeedback('Copie refusée par le navigateur'); } };
  const supprimer = async () => { if (!selection) return; if (!confirm(`Supprimer définitivement la preuve ${selection.id} ?`)) return; try { await api(`/api/hits/${selection.id}`, { method: 'DELETE' }); setSelection(null); await load(); } catch (reason) { setFeedback(reason instanceof Error ? reason.message : 'Suppression impossible'); } };
  const send = async (event: React.FormEvent<HTMLFormElement>) => { event.preventDefault(); if (!selection) return; const data = new FormData(event.currentTarget); setBusy(true); try { await api(`/api/hits/${selection.id}/send`, { method: 'POST', body: JSON.stringify({ to: data.get('to'), host: data.get('host'), port: Number(data.get('port')), username: data.get('username'), from: data.get('from'), subject: data.get('subject'), body: data.get('body') }) }); setFeedback('Message envoyé'); setEnvoi(false); } catch (reason) { setFeedback(reason instanceof Error ? reason.message : 'Envoi impossible'); } finally { setBusy(false); } };
  const deposer = async (force = false) => { if (!selection) return; setBusy(true); setFeedback(''); setConflit(false); try { const data = await api<{ lien: string }>(`/api/hits/${selection.id}/mailer${force ? '?force=1' : ''}`, { method: 'POST', body: '{}' }); setLienMailer(data.lien); setFeedback(force ? 'Mailer déposé en forçant le bail' : 'Mailer déposé'); await load(); } catch (reason) { if (reason instanceof APIError && reason.status === 409) { setConflit(true); setFeedback(reason.message); } else { setFeedback(reason instanceof Error ? reason.message : 'Dépôt impossible'); } } finally { setBusy(false); } };
  const testRapide = async () => { if (!selection || !adresseTest) return; setBusy(true); setFeedback(''); try { const res = await api<{ resultat: string }>(`/api/hits/${selection.id}/mailer/envoyer`, { method: 'POST', body: JSON.stringify({ de: `hydra@${selection.host}`, vers: adresseTest, sujet: 'Test HYDRA', corps: 'Message de test.' }) }); setFeedback(`Envoi: ${res.resultat}`); } catch (reason) { setFeedback(reason instanceof Error ? reason.message : 'Envoi impossible'); } finally { setBusy(false); } };
  const envoyerMailer = async (event: React.FormEvent<HTMLFormElement>) => { event.preventDefault(); if (!selection) return; const data = new FormData(event.currentTarget); setBusy(true); try { const res = await api<{ resultat: string }>(`/api/hits/${selection.id}/mailer/envoyer`, { method: 'POST', body: JSON.stringify({ de: data.get('de'), vers: data.get('vers'), sujet: data.get('sujet'), corps: data.get('corps') }) }); setFeedback(`Envoi: ${res.resultat}`); setEnvoiMailer(false); } catch (reason) { setFeedback(reason instanceof Error ? reason.message : 'Envoi impossible'); } finally { setBusy(false); } };
  const choisir = (hit: Hit) => { setSelection(hit); setEnvoi(false); setFeedback(''); setConflit(false); };
  return <section><PageTitle eyebrow="BIBLIOTHÈQUE" title="Expositions rédigées" description="Déduplication par empreinte et service. Le score est une priorité de remédiation, pas une valeur financière." action={<a className="secondary button-link" href="/api/hits/export.csv"><Download size={16} />Exporter CSV</a>} />
    <form className="filter-bar" onSubmit={submit}><Field label="Recherche"><input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="hôte, chemin, vulnérabilité" /></Field><Field label="Service"><input value={service} onChange={(e) => setService(e.target.value)} placeholder="smtp, aws…" /></Field><Field label="Statut"><select value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Tous</option>{statuts.map((valeur) => <option key={valeur} value={valeur}>{valeur}</option>)}</select></Field><button className="primary"><Search size={16} />Filtrer</button></form>
    {error && <div className="feedback error">{error}</div>}
    <div className="hits-layout">
      <div>{hits.length === 0 ? <Empty>Aucune preuve ne correspond aux filtres.</Empty> : <DataTable label="Bibliothèque de preuves" headers={['Service', 'Cible', 'Vulnérabilité', 'Points', 'Statut', 'Dernier passage']}>{hits.map((hit) => <tr key={hit.id} className={`hit-row${selection?.id === hit.id ? ' selected' : ''}`} onClick={() => choisir(hit)}><td><span className="tag">{hit.service}</span></td><td className="mono truncate">{hit.host}{hit.path}</td><td>{hit.vuln}</td><td>{hit.points}</td><td>{hit.status}</td><td>{date(hit.last_seen)}</td></tr>)}</DataTable>}</div>
      <aside className="detail-panel" aria-live="polite">
        {!selection ? <p className="detail-empty">Sélectionne une preuve pour ouvrir son dossier.</p> : <>
          <h2>Dossier {selection.id}</h2>
          <dl className="detail-list">
            <div><dt>Service</dt><dd><span className="tag">{selection.service}</span></dd></div>
            <div><dt>URL</dt><dd className="mono">{selection.host}{selection.path}</dd></div>
            <div><dt>Vulnérabilité</dt><dd>{selection.vuln}</dd></div>
            <div><dt>Preuve</dt><dd className="mono redacted">{selection.secret_redacted}</dd></div>
            <div><dt>Statut</dt><dd>{selection.status}</dd></div>
            <div><dt>Points</dt><dd>{selection.points} · priorité {selection.cash_score}/100</dd></div>
            <div><dt>Dernier passage</dt><dd>{date(selection.last_seen)}</dd></div>
          </dl>
          {selection.vuln === 'mailer-php' && <p className="detail-note mono">{selection.secret_redacted}</p>}
          {lienMailer && <p className="detail-note mono">{lienMailer}</p>}
          {feedback && <p className="detail-note">{feedback}</p>}
          <div className="button-row">
            {selection.vuln === 'mailer-php' && <button className="primary" onClick={() => setEnvoiMailer(true)}><Send size={16} />Tester l'envoi</button>}
            {selection.vuln === 'mailer-php' && adresseTest && <button className="primary" disabled={busy} onClick={() => void testRapide()}><Send size={16} />Test vers {adresseTest}</button>}
            <button className="secondary" disabled={busy} onClick={() => void deposer()}><FileUp size={16} />Mailer</button>
            {conflit && <button className="primary" disabled={busy} onClick={() => void deposer(true)}><ShieldCheck size={16} />Forcer</button>}
            {selection.smtp_usable && <button className="secondary" onClick={() => setEnvoi(true)}><Send size={16} />Renvoyer</button>}
            <button className="secondary" onClick={() => void copier()}><Copy size={16} />Copier</button>
            <button className="icon-button danger" onClick={() => void supprimer()} aria-label="Supprimer la preuve"><Trash2 size={16} /></button><button className="icon-button" onClick={() => { setSelection(null); setEnvoi(false); setFeedback(''); }} aria-label="Fermer le dossier"><X size={16} /></button>
          </div>
        </>}
      </aside>
    </div>
    {envoiMailer && selection && <form className="work-form" onSubmit={envoyerMailer}><h2><Send size={18} />Envoi par le mailer {selection.id}</h2><div className="form-grid two"><Field label="Destinataire" hint="adresse de test paramétrable"><input name="vers" type="email" required defaultValue={adresseTest} /></Field><Field label="Expéditeur"><input name="de" type="email" required defaultValue="hydra@lab.securedosc.work" /></Field></div><Field label="Sujet"><input name="sujet" maxLength={200} defaultValue="Test HYDRA" /></Field><Field label="Corps"><textarea name="corps" rows={4} defaultValue="Message de test." /></Field><div className="button-row"><button className="primary" disabled={busy}><Send size={16} />Envoyer</button><button type="button" className="secondary" onClick={() => setEnvoiMailer(false)}>Fermer</button></div></form>}
    {envoi && selection && <form className="work-form" onSubmit={send}><h2><Send size={18} />Envoi depuis le hit {selection.id}</h2><div className="form-grid two"><Field label="Destinataire"><input name="to" type="email" required /></Field><Field label="Expéditeur" hint="vide = identifiant trouvé"><input name="from" type="email" /></Field></div><div className="form-grid three"><Field label="Hôte SMTP" hint="vide = smtp.domaine"><input name="host" placeholder="smtp.exemple.tld" /></Field><Field label="Port"><input name="port" type="number" min="1" max="65535" defaultValue="587" /></Field><Field label="Utilisateur" hint="vide = identifiant trouvé"><input name="username" /></Field></div><Field label="Sujet"><input name="subject" required maxLength={200} defaultValue="Test HYDRA" /></Field><Field label="Corps"><textarea name="body" required rows={5} defaultValue="Message envoyé depuis un identifiant SMTP découvert." /></Field><div className="button-row"><button className="primary" disabled={busy}><Send size={16} />Envoyer</button><button type="button" className="secondary" onClick={() => setEnvoi(false)}>Fermer</button></div></form>}
  </section>;
}

export function AddonsPage() {
  const [addons, setAddons] = useState<Addon[]>([]); const [validation, setValidation] = useState('');
  useEffect(() => { api<{ addons: Addon[]; validation: string }>('/api/addons').then((data) => { setAddons(data.addons); setValidation(data.validation); }).catch(() => setAddons([])); }, []);
  return <section><PageTitle eyebrow="ANALYSE LOCALE" title="Registre des services" description={validation || 'Classification et recommandations de remédiation.'} />
    <div className="scope-note"><ShieldCheck size={20} /><span>Aucun addon n’utilise un secret découvert pour se connecter à un compte tiers. La rotation reste une action manuelle du propriétaire.</span></div>
    <div className="addon-list">{addons.map((addon) => <article key={addon.name}><div><span className="tag">{addon.category}</span><h2>{addon.name}</h2></div><p>{addon.description}</p><span className="state detected">preuve locale</span></article>)}</div>
  </section>;
}
