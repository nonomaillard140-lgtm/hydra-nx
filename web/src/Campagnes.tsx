import { useEffect, useState } from 'react';
import { MailCheck, Play, Square } from 'lucide-react';
import { api } from './api';
import type { Campagne, EnvoiCampagne } from './types';
import { DataTable, Empty, Field, PageTitle, date } from './ui';

const etats = (campagne: Campagne) => `${campagne.envoyes}/${campagne.total}`;

export default function CampagnesPage() {
  const [campagnes, setCampagnes] = useState<Campagne[]>([]);
  const [choisie, setChoisie] = useState<Campagne | null>(null);
  const [envois, setEnvois] = useState<EnvoiCampagne[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [adresse, setAdresse] = useState('');

  const charger = async () => {
    try {
      const data = await api<{ campagnes: Campagne[]; adresse_defaut: string }>('/api/campagnes');
      setCampagnes(data.campagnes || []);
      setAdresse((courante) => courante || data.adresse_defaut || '');
    } catch {
      setCampagnes([]);
    }
  };

  useEffect(() => {
    void charger();
    const timer = window.setInterval(() => void charger(), 3000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!choisie) {
      setEnvois([]);
      return;
    }
    api<{ envois: EnvoiCampagne[] }>(`/api/campagnes/${choisie.id}`)
      .then((data) => setEnvois(data.envois || []))
      .catch(() => setEnvois([]));
  }, [choisie, campagnes]);

  const lancer = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setMessage('');
    try {
      const campagne = await api<Campagne>('/api/campagnes', {
        method: 'POST',
        body: JSON.stringify({
          adresse,
          expediteur: data.get('expediteur'),
          sujet: data.get('sujet'),
          corps: data.get('corps'),
          repetitions: Number(data.get('repetitions') || 1),
        }),
      });
      void api('/api/settings/mailer', { method: 'POST', body: JSON.stringify({ adresse }) }).catch(() => undefined);
      setMessage(`Campagne ${campagne.id} lancée`);
      setChoisie(campagne);
      await charger();
    } catch (reason) {
      setMessage(reason instanceof Error ? reason.message : 'Lancement impossible');
    } finally {
      setBusy(false);
    }
  };

  const arreter = async () => {
    if (!choisie) return;
    try {
      await api(`/api/campagnes/${choisie.id}/arreter`, { method: 'POST', body: '{}' });
      setMessage('Arrêt demandé');
      await charger();
    } catch (reason) {
      setMessage(reason instanceof Error ? reason.message : 'Arrêt impossible');
    }
  };

  return <section>
    <PageTitle eyebrow="DIFFUSION" title="Tests d’inbox" description="Envoi contrôlé vers une adresse unique, depuis chaque mailer déployé, avec relevé par envoi." />
    <form className="work-form" onSubmit={lancer}>
      <h2><MailCheck size={18} />Nouvelle campagne</h2>
      <div className="form-grid two">
        <Field label="Adresse de test" hint="dernière utilisée mémorisée"><input name="adresse" type="email" required value={adresse} onChange={(evenement) => setAdresse(evenement.target.value)} /></Field>
        <Field label="Expéditeur" hint="vide = hydra@domaine du premier mailer"><input name="expediteur" type="email" defaultValue={campagnes[0]?.expediteur || ''} /></Field>
      </div>
      <div className="form-grid two">
        <Field label="Sujet"><input name="sujet" maxLength={200} defaultValue="Test" /></Field>
        <Field label="Répétitions par mailer" hint="1 à 20"><input name="repetitions" type="number" min="1" max="20" defaultValue="1" /></Field>
      </div>
      <Field label="Corps"><textarea name="corps" rows={3} defaultValue="Message de test." /></Field>
      <div className="button-row"><button className="primary" disabled={busy}><Play size={16} />Lancer</button></div>
    </form>
    {message && <div className="feedback info">{message}</div>}
    <div className="hits-layout">
      <div>{campagnes.length === 0 ? <Empty>Aucune campagne pour le moment.</Empty> : <DataTable label="Campagnes" headers={['Adresse', 'Expéditeur', 'Avancement', 'Échecs', 'Statut', 'Créée']}>{campagnes.map((campagne) => <tr key={campagne.id} className={`hit-row${choisie?.id === campagne.id ? ' selected' : ''}`} onClick={() => setChoisie(campagne)}><td className="mono truncate">{campagne.adresse}</td><td className="mono truncate">{campagne.expediteur}</td><td>{etats(campagne)}</td><td>{campagne.echecs}</td><td>{campagne.statut}</td><td>{date(campagne.cree_le)}</td></tr>)}</DataTable>}</div>
      <aside className="detail-panel" aria-live="polite">
        {!choisie ? <p className="detail-empty">Sélectionne une campagne pour voir le relevé.</p> : <>
          <h2>Campagne {choisie.id}</h2>
          <dl className="detail-list">
            <div><dt>Adresse</dt><dd className="mono">{choisie.adresse}</dd></div>
            <div><dt>Sujet</dt><dd>{choisie.sujet}</dd></div>
            <div><dt>Avancement</dt><dd>{etats(choisie)} · {choisie.echecs} échec(s)</dd></div>
            <div><dt>Statut</dt><dd>{choisie.statut}</dd></div>
          </dl>
          {choisie.statut === 'en_cours' && <div className="button-row"><button className="secondary" onClick={() => void arreter()}><Square size={16} />Arrêter</button></div>}
          <h3>Relevé</h3>
          {envois.length === 0 ? <Empty>Aucun envoi enregistré.</Empty> : <DataTable label="Relevé des envois" headers={['Preuve', 'Résultat', 'Détail', 'Date']}>{envois.map((envoi) => <tr key={envoi.id}><td>{envoi.hit_id}</td><td>{envoi.status}</td><td className="mono truncate">{envoi.error || '—'}</td><td>{date(envoi.sent_at)}</td></tr>)}</DataTable>}
        </>}
      </aside>
    </div>
  </section>;
}
