// The boomstack.report/v1 shape (docs/report-v1.md). A report can come from any file someone opens,
// so every field is optional and every value is checked where it is used. Unknown fields are ignored.

export const ACTIONS = ["allow", "warn", "block"] as const;
export const BANDS = ["low", "medium", "high", "critical", "unknown"] as const;
export const STAGE_STATUSES = ["ok", "warn", "failed", "skipped", "disabled"] as const;
export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const POST_CHECK = ["passed", "failed", "skipped"] as const;

export type Verdict = (typeof ACTIONS)[number] | "other";
export type Band = (typeof BANDS)[number] | "other";
export type StageStatus = (typeof STAGE_STATUSES)[number] | "other";
export type Severity = (typeof SEVERITIES)[number] | "other";

export interface Stage {
  id?: string;
  label?: string;
  status?: string;
  duration_ms?: number;
  detail?: string;
}

export interface Evidence {
  kind?: string;
  location?: string;
  excerpt?: string;
}

export interface Finding {
  signal_id?: string;
  family?: string;
  group?: string;
  plugin_id?: string;
  severity?: string;
  confidence?: number;
  weight?: number;
  contribution?: number;
  counted?: boolean;
  suppressed_by?: string | null;
  in_script?: boolean;
  explanation?: string;
  evidence?: Evidence[];
}

export interface Report {
  schema?: string;
  generated_at?: string;
  tool?: { name?: string; version?: string };
  command?: string;
  mode?: string;
  target?: { kind?: string; spec?: string | null; path?: string | null };
  package?: Record<string, unknown> | null;
  stages?: Stage[];
  plugins?: Record<string, unknown>[];
  features?: Record<string, unknown> | null;
  findings?: Finding[];
  risk?: {
    score?: number;
    band?: string;
    complete?: boolean;
    incomplete_reasons?: string[];
    thresholds?: Record<string, unknown>;
    [key: string]: unknown;
  };
  decision?: {
    action?: string;
    effective_action?: string;
    rule_id?: string;
    policy_version?: string;
    policy_source?: string;
    policy_sha256?: string;
    exception_id?: string | null;
    confirmed_by_user?: boolean | null;
  };
  install?: {
    attempted?: boolean;
    argv?: string[];
    exit_code?: number | null;
    detail?: string;
    post_check?: { status?: string; detail?: string; [key: string]: unknown } | null;
    [key: string]: unknown;
  } | null;
  limitations?: string[];
  exit_code?: number;
  duration_ms?: number;
  [key: string]: unknown;
}
