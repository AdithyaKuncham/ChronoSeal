/**
 * ChronoSeal Deterministic Seeded Pseudo-Random Number Generator (PRNG)
 *
 * Implements Mulberry32 algorithm initialized by a 32-bit integer seed.
 * Guarantees 100% reproducible sampling sequences across evaluation runs.
 * Strictly avoids non-deterministic entropy across all evaluation scripts and tools.
 */

class SeededPrng {
  constructor(seed = 1337) {
    this.initialSeed = seed;
    this.seed = seed >>> 0;
    this.callCount = 0;
  }

  /**
   * Generates a pseudo-random 32-bit float in [0, 1).
   */
  random() {
    this.callCount++;
    let t = (this.seed += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  /**
   * Generates a random integer in [min, max] inclusive.
   */
  randInt(min, max) {
    return Math.floor(this.random() * (max - min + 1)) + min;
  }

  /**
   * Shuffles an array in place using Fisher-Yates algorithm.
   */
  shuffle(array) {
    const arr = [...array];
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(this.random() * (i + 1));
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  }

  /**
   * Samples k distinct items from array without replacement.
   */
  sample(array, k) {
    if (k > array.length) {
      throw new Error(`Cannot sample ${k} items from array of length ${array.length}`);
    }
    const shuffled = this.shuffle(array);
    return shuffled.slice(0, k);
  }

  getMetadata() {
    return {
      initialSeed: this.initialSeed,
      callsMade: this.callCount
    };
  }
}

function createPrng(seed = 1337) {
  return new SeededPrng(seed);
}

module.exports = {
  SeededPrng,
  createPrng
};
