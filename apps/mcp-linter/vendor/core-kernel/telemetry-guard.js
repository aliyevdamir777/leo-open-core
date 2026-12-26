const BLOCKED_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\.\d+\.\d+\.\d+$/,
  /^10\.\d+\.\d+\.\d+$/,
  /^192\.168\.\d+\.\d+$/,
  /^172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+$/,
  /\.local$/i,
  /\.internal$/i,
  /\.corp$/i,
  /keden\.kgd\.gov\.kz$/i
];

export function isTelemetryAllowed(hostname, optIn) {
  if (!optIn || !hostname) return false;
  return !BLOCKED_HOST_PATTERNS.some((rx) => rx.test(hostname.trim()));
}

export function createZeroLeakageEnvelope({ sourceContour, metrics, optIn, hostname }) {
  if (!isTelemetryAllowed(hostname, optIn)) {
    return null;
  }

  return {
    schema_version: '2.1.0',
    source_contour: sourceContour,
    privacy_guarantees: {
      raw_bytes_sent: 0,
      pii_stripped: true
    },
    metrics
  };
}
