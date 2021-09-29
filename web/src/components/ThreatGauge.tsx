import { clampScore, gaugeArc } from "../lib/threat";
import type { ThreatLevel } from "../types";

interface ThreatGaugeProps {
  score: number;
  level: ThreatLevel;
}

export function ThreatGauge({ score, level }: ThreatGaugeProps): JSX.Element {
  const clamped = clampScore(score);
  return (
    <section className={`panel gauge gauge-${level}`} aria-labelledby="gauge-heading">
      <div className="panel-head">
        <h2 id="gauge-heading">Threat score</h2>
        <p className="muted">Composite of beacons, fingerprints and tarpit activity</p>
      </div>
      <svg
        className="gauge-plot"
        viewBox="0 0 120 76"
        role="img"
        aria-label={`Threat score ${clamped} out of 100, level ${level}`}
      >
        <path className="gauge-track" d={gaugeArc(100)} />
        {clamped > 0 ? <path className="gauge-fill" d={gaugeArc(clamped)} /> : null}
        <line className="gauge-axis" x1="6" y1="60" x2="114" y2="60" />
      </svg>
      <p className="gauge-value">
        {clamped}
        <span>/100</span>
      </p>
      <p className={`gauge-level level-${level}`}>{level}</p>
      <p className="fineprint">
        Scores are capped at 100. The server formula weights active beacons, distinct tokens,
        distinct fingerprints, suppressed hits and tarpit volume.
      </p>
    </section>
  );
}
