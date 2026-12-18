/** Latency samples kept for the rolling figures: 20 s at the default 2 s probe. */
export const RTT_WINDOW = 10;

export interface RttStats {
  /** Median round trip in ms, or null before the first reply. */
  rttMs: number | null;
  /** Mean absolute deviation from the median; null until there are two samples. */
  jitterMs: number | null;
  /** How many probes are behind these numbers. */
  samples: number;
}

/**
 * Median rather than mean, and mean absolute deviation rather than standard
 * deviation: one stalled probe must not move the headline number.
 */
export function rttStats(samplesMs: readonly number[]): RttStats {
  const usable = samplesMs.filter((n) => Number.isFinite(n) && n >= 0);
  if (usable.length === 0) return { rttMs: null, jitterMs: null, samples: 0 };
  const sorted = [...usable].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
  if (usable.length === 1) return { rttMs: Math.round(median), jitterMs: null, samples: 1 };
  const mad = usable.reduce((sum, n) => sum + Math.abs(n - median), 0) / usable.length;
  return { rttMs: Math.round(median), jitterMs: Math.round(mad * 10) / 10, samples: usable.length };
}

/** Pushes a sample into a fixed-size window, oldest out. */
export function pushSample(window: readonly number[], sample: number, size = RTT_WINDOW): number[] {
  const next = [...window, sample];
  return next.length > size ? next.slice(next.length - size) : next;
}
