import { useEffect, useState } from "react";
import { Plus, Trash2, Zap } from "lucide-react";
import { api } from "./api";
import { DataTable, Empty, Feedback, Field, PageTitle, date, formData, submitForm } from "./ui";

type Notify = (message: string, kind?: "error" | "success") => void;
type Proxy = { id: number; url: string; label: string; actif: boolean; etat: string; latency_ms: number; last_check_at: string | null; created_at: string };

export default function ProxiesPage({ notify }: { notify: Notify }) {
  const [items, setItems] = useState<Proxy[]>([]); const [busy, setBusy] = useState(false); const [error, setError] = useState("");
  const load = async () => { try { setItems(await api<Proxy[]>("/api/proxies")); } catch (reason) { setError(reason instanceof Error ? reason.message : "Chargement impossible"); } };
  useEffect(() => { void load(); }, []);
  const ajouter = async (event: React.FormEvent<HTMLFormElement>) => { const data = formData(event); const form = event.currentTarget; await submitForm(() => api("/api/proxies", { method: "POST", body: JSON.stringify({ url: data.get("url"), label: data.get("label") }) }), setBusy, notify, "Proxy ajoute"); form.reset(); await load(); };
  const tester = async (id: number) => { await submitForm(async () => { const resultat = await api<{ ok: boolean; latency_ms: number; ip?: string }>(`/api/proxies/${id}/test`, { method: "POST" }); if (!resultat.ok) throw new Error("proxy injoignable"); notify(`Sortie valide en ${resultat.latency_ms} ms`); }, setBusy, notify, "Test termine"); await load(); };
  const retirer = async (id: number) => { await submitForm(() => api(`/api/proxies/${id}`, { method: "DELETE" }), setBusy, notify, "Proxy retire"); await load(); };

  return <section><PageTitle eyebrow="SORTIE RÉSEAU" title="Proxys" description="Pool de sortie des scans. Collage par hôte, écartement automatique des proxies défaillants, repli direct systématique." />
    <div className="send-band"><div><span className="eyebrow">PROXYS</span><strong>{items.length}</strong></div><div><span className="eyebrow">VALIDÉS</span><strong>{items.filter((item) => item.etat === "ok").length}</strong></div><div><span className="eyebrow">EN ÉCHEC</span><strong>{items.filter((item) => item.etat === "echec").length}</strong></div></div>
    <Feedback message={error} kind="error" />
    <form className="work-form" onSubmit={ajouter}><div className="form-grid two"><Field label="Adresse" hint="http://, https://, socks5:// ou hote:port"><input name="url" required placeholder="socks5://127.0.0.1:1080" /></Field><Field label="Libellé"><input name="label" /></Field></div><div className="button-row"><button className="primary" disabled={busy}><Plus size={16} />Ajouter</button></div></form>
    {items.length === 0 ? <Empty>Aucun proxy : le scan sort en direct.</Empty> : <DataTable label="Proxys" headers={["Adresse", "Libellé", "État", "Latence", "Dernier essai", "Actions"]}>{items.map((item) => <tr key={item.id}><td className="mono">{item.url}</td><td>{item.label || "—"}</td><td><span className={`state ${item.etat === "ok" ? "detected" : item.etat === "echec" ? "cancelled" : ""}`}>{item.etat}</span></td><td>{item.latency_ms ? `${item.latency_ms} ms` : "—"}</td><td>{item.last_check_at ? date(item.last_check_at) : "—"}</td><td><div className="button-row"><button type="button" className="icon-button" disabled={busy} onClick={() => void tester(item.id)} aria-label="Tester"><Zap size={16} /></button><button type="button" className="icon-button danger" disabled={busy} onClick={() => void retirer(item.id)} aria-label="Retirer"><Trash2 size={16} /></button></div></td></tr>)}</DataTable>}
  </section>;
}
