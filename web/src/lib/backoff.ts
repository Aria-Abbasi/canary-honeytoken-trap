export const POLL_BASE_MS = 5000;
export const POLL_MAX_MS = 60000;

export function nextPollDelay(
  previousDelayMs: number,
  succeeded: boolean,
  baseMs: number = POLL_BASE_MS,
  maxMs: number = POLL_MAX_MS
): number {
  if (succeeded) {
    return baseMs;
  }
  const previous =
    Number.isFinite(previousDelayMs) && previousDelayMs > 0 ? previousDelayMs : baseMs;
  return Math.min(previous * 2, maxMs);
}
