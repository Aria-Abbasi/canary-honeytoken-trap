import type { StatsResponse } from "../types";

interface StatsStripProps {
  stats: StatsResponse;
}

export function StatsStrip({ stats }: StatsStripProps): JSX.Element {
  const cards = [
    {
      label: "Active tokens",
      value: stats.tokens.active,
      hint: `${stats.tokens.total} planted`
    },
    {
      label: "Beacons 24h",
      value: stats.events.last_24h,
      hint: `${stats.events.total} all time`
    },
    {
      label: "Tarpit hits",
      value: stats.tarpit.hits,
      hint: `${stats.tarpit.unique_ips} addresses`
    },
    {
      label: "Failed alerts",
      value: stats.alerts.failed,
      hint: `${stats.alerts.sent} delivered`
    }
  ];
  return (
    <dl className="stats-strip" aria-label="Deception platform summary">
      {cards.map((card) => (
        <div className="stat" key={card.label}>
          <dt>{card.label}</dt>
          <dd>{card.value}</dd>
          <span className="muted">{card.hint}</span>
        </div>
      ))}
    </dl>
  );
}
