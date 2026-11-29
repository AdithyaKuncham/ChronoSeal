/**
 * ChronoSeal Evaluation Metrics Summarizer & Statistical Aggregator
 *
 * Computes official descriptive statistics (min, median, p95 [n >= 20], max, mean, sample stdev),
 * handles warm-up exclusions, detects outliers, and exports summary.json and CSV files.
 */

const fs = require("fs");
const path = require("path");

function calculateStatistics(rawValues, options = {}) {
  const warmupCount = options.warmupRuns || 0;
  const warmup = rawValues.slice(0, warmupCount);
  const evalValues = rawValues.slice(warmupCount);

  if (evalValues.length === 0) {
    return {
      n_runs: 0,
      min: null,
      median: null,
      p95: null,
      max: null,
      mean: null,
      sample_stdev: null,
      outliers: [],
      warmup_runs: warmup
    };
  }

  const n = evalValues.length;
  const sorted = [...evalValues].sort((a, b) => a - b);

  const min = sorted[0];
  const max = sorted[n - 1];
  const mean = sorted.reduce((sum, val) => sum + val, 0) / n;

  // Median (odd: middle, even: average of middle two)
  let median;
  const mid = Math.floor(n / 2);
  if (n % 2 !== 0) {
    median = sorted[mid];
  } else {
    median = (sorted[mid - 1] + sorted[mid]) / 2;
  }

  // 95th percentile ONLY when n >= 20
  let p95 = null;
  if (n >= 20) {
    const p95Idx = Math.ceil(0.95 * n) - 1;
    p95 = sorted[Math.max(0, Math.min(n - 1, p95Idx))];
  }

  // Sample standard deviation (Bessel's correction n - 1)
  let sample_stdev = 0;
  if (n > 1) {
    const variance = sorted.reduce((acc, val) => acc + (val - mean) ** 2, 0) / (n - 1);
    sample_stdev = Math.sqrt(variance);
  }

  // Outlier detection using IQR (Interquartile Range)
  const q1 = sorted[Math.floor(n * 0.25)];
  const q3 = sorted[Math.floor(n * 0.75)];
  const iqr = q3 - q1;
  const lowerBound = q1 - 1.5 * iqr;
  const upperBound = q3 + 1.5 * iqr;
  const outliers = evalValues.filter(val => val < lowerBound || val > upperBound);

  return {
    n_runs: n,
    min: Number(min.toFixed(4)),
    median: Number(median.toFixed(4)),
    p95: p95 !== null ? Number(p95.toFixed(4)) : null,
    max: Number(max.toFixed(4)),
    mean: Number(mean.toFixed(4)),
    sample_stdev: Number(sample_stdev.toFixed(4)),
    percentileMethod: "nearest-rank (ceil(0.95 * n) - 1)",
    outliers,
    warmup_runs: warmup
  };
}

function generateCsvString(records, headers) {
  const lines = [headers.join(",")];
  for (const rec of records) {
    const row = headers.map(h => {
      const val = rec[h] !== undefined && rec[h] !== null ? rec[h] : "";
      return typeof val === "string" && val.includes(",") ? `"${val}"` : val;
    });
    lines.push(row.join(","));
  }
  return lines.join("\n");
}

function summarizeEvaluationResults(evalOutputDir, resultsMap, envFacts) {
  const summaryJsonPath = path.join(evalOutputDir, "summary.json");
  const summaries = [];

  for (const [expId, expData] of Object.entries(resultsMap)) {
    if (expData && expData.benchmarks) {
      for (const b of expData.benchmarks) {
        if (b.kind === "count") {
          summaries.push({
            experiment: expId,
            condition: b.condition,
            kind: "count",
            passed: b.passed !== undefined ? b.passed : (b.rawValues ? b.rawValues[0] : 0),
            total: b.total !== undefined ? b.total : (b.rawValues ? b.rawValues[0] : 0),
            summary: b.summary || `${b.passed} of ${b.total} rejected`,
            raw_file: `${expId}.json#${b.key || b.condition}`
          });
          continue;
        }
        const stats = calculateStatistics(b.rawValues || [], { warmupRuns: b.warmupRuns || 0 });
        summaries.push({
          experiment: expId,
          condition: b.condition,
          unit: b.unit || "ms",
          ...stats,
          raw_file: `${expId}.json#${b.key || b.condition}`
        });
      }
    }
  }

  const outputSummary = {
    isoTimestamp: new Date().toISOString(),
    environment: envFacts,
    totalSummaries: summaries.length,
    summaries
  };

  fs.writeFileSync(summaryJsonPath, JSON.stringify(outputSummary, null, 2), "utf8");

  // Export CSV Tabs
  const csvHeaders = ["experiment", "condition", "n_runs", "min", "median", "p95", "max", "mean", "sample_stdev", "unit", "raw_file"];
  const allCsvPath = path.join(evalOutputDir, "all_metrics.csv");
  fs.writeFileSync(allCsvPath, generateCsvString(summaries, csvHeaders), "utf8");

  // Filter CSV Tabs
  const gasRecords = summaries.filter(s => s.experiment === "E1" || s.unit === "gas");
  fs.writeFileSync(path.join(evalOutputDir, "Gas_Cost.csv"), generateCsvString(gasRecords, csvHeaders), "utf8");

  const latencyRecords = summaries.filter(s => s.experiment === "E5" || s.experiment === "E4" || (s.unit === "ms" && s.experiment !== "E2"));
  fs.writeFileSync(path.join(evalOutputDir, "Latency.csv"), generateCsvString(latencyRecords, csvHeaders), "utf8");

  const cryptoRecords = summaries.filter(s => s.experiment === "E2");
  fs.writeFileSync(path.join(evalOutputDir, "Threshold_Scalability.csv"), generateCsvString(cryptoRecords, csvHeaders), "utf8");

  const rejectionRecords = summaries.filter(s => s.experiment === "E6");
  fs.writeFileSync(path.join(evalOutputDir, "Security_Tests.csv"), generateCsvString(rejectionRecords, csvHeaders), "utf8");

  const loadRecords = summaries.filter(s => s.experiment === "E7" || s.experiment === "E8");
  fs.writeFileSync(path.join(evalOutputDir, "Scalability_Load.csv"), generateCsvString(loadRecords, csvHeaders), "utf8");

  return outputSummary;
}

module.exports = {
  calculateStatistics,
  summarizeEvaluationResults,
  generateCsvString
};
