import type { ThreatLevel } from "../types";

export const LOW_LIMIT = 20;
export const ELEVATED_LIMIT = 45;
export const HIGH_LIMIT = 70;

export function levelForScore(score: number): ThreatLevel {
  if (score < LOW_LIMIT) {
    return "low";
  }
  if (score < ELEVATED_LIMIT) {
    return "elevated";
  }
  if (score < HIGH_LIMIT) {
    return "high";
  }
  return "critical";
}

export function clampScore(score: number): number {
  if (!Number.isFinite(score)) {
    return 0;
  }
  return Math.min(100, Math.max(0, Math.round(score)));
}

export function gaugeArc(score: number, radius = 54, centerX = 60, centerY = 60): string {
  const clamped = clampScore(score);
  const angle = Math.PI * (1 - clamped / 100);
  const x = centerX + radius * Math.cos(angle);
  const y = centerY - radius * Math.sin(angle);
  return `M ${centerX - radius} ${centerY} A ${radius} ${radius} 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)}`;
}
