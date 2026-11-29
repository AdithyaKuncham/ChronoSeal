/**
 * ChronoSeal Evaluation Timer & Clock Resolution Measurement
 *
 * Provides monotonic high-resolution timing (performance.now) for intra-process benchmarks
 * and wall-clock logging (Date.now) across distributed processes.
 */

const { performance } = require("perf_hooks");

/**
 * Measures the smallest nonzero time difference across 10,000 consecutive clock reads.
 */
function measureClockResolution() {
  const iterations = 10000;

  // 1. performance.now resolution
  let minPerfDelta = Infinity;
  let prevPerf = performance.now();
  for (let i = 0; i < iterations; i++) {
    const now = performance.now();
    const delta = now - prevPerf;
    if (delta > 0 && delta < minPerfDelta) {
      minPerfDelta = delta;
    }
    prevPerf = now;
  }

  // 2. Date.now resolution
  let minDateDelta = Infinity;
  let prevDate = Date.now();
  for (let i = 0; i < iterations; i++) {
    const now = Date.now();
    const delta = now - prevDate;
    if (delta > 0 && delta < minDateDelta) {
      minDateDelta = delta;
    }
    prevDate = now;
  }

  return {
    performanceNowResolutionMs: minPerfDelta === Infinity ? 0 : minPerfDelta,
    dateNowResolutionMs: minDateDelta === Infinity ? 0 : minDateDelta,
    iterations
  };
}

class BenchmarkTimer {
  constructor() {
    this.startPerf = 0;
    this.endPerf = 0;
    this.startDate = 0;
    this.endDate = 0;
  }

  start() {
    this.startDate = Date.now();
    this.startPerf = performance.now();
    return this;
  }

  stop() {
    this.endPerf = performance.now();
    this.endDate = Date.now();
    return this;
  }

  get durationMs() {
    return this.endPerf - this.startPerf;
  }

  get wallDurationMs() {
    return this.endDate - this.startDate;
  }
}

module.exports = {
  measureClockResolution,
  BenchmarkTimer,
  now: () => performance.now(),
  wallNow: () => Date.now()
};
