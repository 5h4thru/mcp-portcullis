export interface CircuitBreakerLimits {
  maxCallsPerMinute: number;
  maxIdenticalCallsPer30s: number;
}

export interface CircuitBreakerResult {
  allowed: boolean;
  reason?: "PER_MINUTE_LIMIT_EXCEEDED" | "IDENTICAL_CALL_LOOP_DETECTED";
  retryAfterSeconds?: number;
}

const ONE_MINUTE_MS = 60_000;
const LOOP_WINDOW_MS = 30_000;

/**
 * Deterministic sliding-window rate limiter and runaway-loop circuit breaker.
 * Tracks both overall per-minute call volume per caller/server and rapid
 * identical (serverSlug + toolName + argsHash) repetitions.
 */
export class CircuitBreaker {
  private readonly perMinuteBuckets = new Map<string, number[]>();
  private readonly identicalBuckets = new Map<string, number[]>();

  constructor(private readonly nowFn: () => number = () => Date.now()) {}

  checkAndRecord(params: {
    actorKey: string;
    serverSlug: string;
    argsHash: string;
    limits: CircuitBreakerLimits;
  }): CircuitBreakerResult {
    const now = this.nowFn();
    const minuteKey = `${params.actorKey}:${params.serverSlug}`;
    const loopKey = `${minuteKey}:${params.argsHash}`;

    const minuteHits = (this.perMinuteBuckets.get(minuteKey) ?? []).filter(
      (ts) => now - ts < ONE_MINUTE_MS,
    );
    if (minuteHits.length >= params.limits.maxCallsPerMinute) {
      const oldest = minuteHits[0]!;
      return {
        allowed: false,
        reason: "PER_MINUTE_LIMIT_EXCEEDED",
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((oldest + ONE_MINUTE_MS - now) / 1000),
        ),
      };
    }

    const loopHits = (this.identicalBuckets.get(loopKey) ?? []).filter(
      (ts) => now - ts < LOOP_WINDOW_MS,
    );
    if (loopHits.length >= params.limits.maxIdenticalCallsPer30s) {
      const oldest = loopHits[0]!;
      return {
        allowed: false,
        reason: "IDENTICAL_CALL_LOOP_DETECTED",
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((oldest + LOOP_WINDOW_MS - now) / 1000),
        ),
      };
    }

    minuteHits.push(now);
    loopHits.push(now);
    this.perMinuteBuckets.set(minuteKey, minuteHits);
    this.identicalBuckets.set(loopKey, loopHits);

    return { allowed: true };
  }
}
