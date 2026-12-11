export type EventType =
  | 'connection_open'
  | 'auth_attempt'
  | 'auth_publickey'
  | 'shell_command'
  | 'connection_close';

export interface HoneypotEvent {
  id: string;
  timestamp: string;
  session_id: string;
  event_type: EventType;
  src_ip: string;
  src_port: number;
  username?: string;
  password?: string;
  command?: string;
  success?: boolean;
  country: string;
  country_iso: string;
  city: string;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  asn_org: string;
  abuse_score: number;
  enrichment_source: string;
}

export type ThreatClassification = 'Anomalous Probe' | 'Routine Scanner';

export interface AttackerProfile {
  src_ip: string;
  event_count: number;
  session_duration_sec: number;
  auth_attempts: number;
  avg_pass_entropy: number;
  command_count: number;
  avg_cmd_len: number;
  abuse_score: number;
  country: string;
  country_iso: string;
  city: string;
  latitude: number | null;
  longitude: number | null;
  asn_org: string;
  usernames: string[];
  commands: string[];
  last_seen: string;
  anomaly_score: number;
  is_anomaly: boolean;
  classification: ThreatClassification;
  pca_x: number;
  pca_y: number;
  payload_cluster: number;
  payload_cluster_label: string;
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  title: string;
  src_ip: string;
  country: string;
  asn_org: string;
  abuse_score: number;
  summary: string;
  command?: string;
  channel: 'Console & Discord' | 'Console Banner';
}

export interface RepoFile {
  path: string;
  category: 'Core Engine' | 'Analytics & CLI' | 'Infrastructure' | 'Documentation';
  language: string;
  summary: string;
  content: string;
}
