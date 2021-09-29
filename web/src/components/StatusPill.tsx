type PillTone = "ok" | "warn" | "muted" | "danger";

const TONES: Record<string, PillTone> = {
  active: "ok",
  sent: "ok",
  revoked: "warn",
  expired: "warn",
  suppressed: "danger",
  failed: "danger",
  pending: "muted"
};

export function StatusPill({ status }: { status: string }): JSX.Element {
  const tone = TONES[status] ?? "muted";
  return <span className={`pill pill-${tone}`}>{status}</span>;
}
