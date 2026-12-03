export type User = { id: number; email: string; username: string; role: 'admin' | 'user'; banned: boolean; created_at: string };
export type Me = { user: User; credits_remaining: number; daily_limit: number; totp_enabled: boolean };
export type AssetList = { id: number; user_id: number; name: string; kind: 'L7' | 'L4'; size: number; authorized: boolean; created_at: string };
export type PathItem = { id: number; raw: string; variants: string[]; tags: string };
export type Crack = { id: number; list_id: number; path_id: number; status: string; stats_json: string; list_name: string; path_raw: string; created_at: string; finished_at?: string };
export type Hit = { id: number; host: string; path: string; vuln: string; service: string; secret_redacted: string; status: string; points: number; cash_score: number; smtp_usable: boolean; last_seen: string };
export type Plan = { id: number; name: string; price_cents: number; duration_hours: number; max_devices: number; daily_credits: number; features_json: string };
export type LicenseItem = { id: number; key: string; plan_id: number; plan_name: string; user_id: number; max_devices: number; expires_at: string; revoked: boolean };
export type NotificationItem = { id: number; addon: string; channel: string; target: string; enabled: boolean };
export type SendItem = { id: number; hit_id: number; from_addr: string; to_addr: string; subject: string; status: string; error: string; smtp_host: string; smtp_port: string; smtp_user: string; sent_at: string };
export type AuditItem = { id: number; actor_name: string; action: string; target: string; meta_json: string; created_at: string };
export type Dashboard = { metrics: Record<string, number>; credits_remaining: number; daily_limit: number; queue_depth: number; scope: string };

export type Campagne = { id: number; adresse: string; expediteur: string; sujet: string; repetitions: number; total: number; envoyes: number; echecs: number; statut: string; cree_le: string };
export type EnvoiCampagne = { id: number; hit_id: number; status: string; error: string; sent_at: string };
