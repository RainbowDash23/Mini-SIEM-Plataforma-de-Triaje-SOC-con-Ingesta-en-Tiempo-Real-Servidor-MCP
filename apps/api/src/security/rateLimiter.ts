export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtEpochSeconds: number;
}

interface BucketWindow {
  timestamps: number[];
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, BucketWindow>();
  private readonly windowMs: number;
  private readonly maxEntries: number;

  constructor(windowMs: number, maxEntries = 10_000) {
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
  }

  public check(key: string, limit: number, nowMs = Date.now()): RateLimitResult {
    const cutoff = nowMs - this.windowMs;
    let bucket = this.buckets.get(key);

    if (!bucket) {
      if (this.buckets.size >= this.maxEntries) {
        this.prune(cutoff);
      }
      bucket = { timestamps: [] };
      this.buckets.set(key, bucket);
    }

    bucket.timestamps = bucket.timestamps.filter((ts) => ts > cutoff);

    const resetAtEpochSeconds = Math.ceil((nowMs + this.windowMs) / 1000);

    if (bucket.timestamps.length >= limit) {
      return {
        allowed: false,
        limit,
        remaining: 0,
        resetAtEpochSeconds,
      };
    }

    bucket.timestamps.push(nowMs);
    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - bucket.timestamps.length),
      resetAtEpochSeconds,
    };
  }

  private prune(cutoff: number): void {
    for (const [key, bucket] of this.buckets.entries()) {
      const remaining = bucket.timestamps.filter((ts) => ts > cutoff);
      if (remaining.length === 0) {
        this.buckets.delete(key);
      } else {
        bucket.timestamps = remaining;
      }
    }
  }
}
