// SPDX-License-Identifier: MIT
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const LEOCORE_ROOT_PUBKEY_SPKI_B64 = 'MCowBQYDK2VwAyEAHpQvc8KLyY/SLD3RTtuajJ+ngjF1ugATj4INe8lfS7o=';

export function canonicalJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return '[' + val.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(val).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

function spkiB64ToKeyObject(b64) {
  const der = Buffer.from(b64, 'base64');
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export class MonotonicClockGuard {
  constructor(initialHighWaterMark = 0) {
    this.highWaterMarkTs = Number(initialHighWaterMark) || 0;
  }

  evaluate(nowTs = Date.now()) {
    if (this.highWaterMarkTs > 0 && nowTs < this.highWaterMarkTs - 600000) {
      return {
        rollbackDetected: true,
        trustedTime: this.highWaterMarkTs,
        code: 'CLOCK_ROLLBACK_DETECTED'
      };
    }
    if (nowTs > this.highWaterMarkTs) {
      this.highWaterMarkTs = nowTs;
    }
    return {
      rollbackDetected: false,
      trustedTime: this.highWaterMarkTs
    };
  }
}

export function verifyThreatBundleBinary(bundleBuffer, {
  expectedTenantId = '*',
  clockGuard = new MonotonicClockGuard(),
  nowTs = Date.now(),
  rootPubKeyB64 = LEOCORE_ROOT_PUBKEY_SPKI_B64
} = {}) {
  const buf = Buffer.isBuffer(bundleBuffer) ? bundleBuffer : Buffer.from(bundleBuffer);
  if (buf.length < 14 + 64) {
    return { valid: false, code: 'MALFORMED_BUNDLE_TOO_SHORT' };
  }

  const magic = buf.subarray(0, 8).toString('ascii');
  if (magic !== 'LEOCORE1') {
    return { valid: false, code: 'INVALID_MAGIC_HEADER' };
  }

  const metaLen = buf.readUInt16BE(8);
  const payloadLen = buf.readUInt32BE(10);
  const expectedTotal = 14 + metaLen + payloadLen + 64;
  if (buf.length !== expectedTotal) {
    return { valid: false, code: 'INVALID_SECTION_LENGTHS' };
  }

  const unsignedPart = buf.subarray(0, 14 + metaLen + payloadLen);
  const signature = buf.subarray(14 + metaLen + payloadLen);
  const digest = crypto.createHash('sha256').update(unsignedPart).digest();

  let sigOk = false;
  try {
    const pubKey = spkiB64ToKeyObject(rootPubKeyB64);
    sigOk = crypto.verify(null, digest, pubKey, signature);
  } catch (_) {
    sigOk = false;
  }
  if (!sigOk) {
    return { valid: false, code: 'INVALID_ED25519_SIGNATURE' };
  }

  let meta;
  try {
    meta = JSON.parse(buf.subarray(14, 14 + metaLen).toString('utf8'));
  } catch (_) {
    return { valid: false, code: 'CORRUPT_METADATA_JSON' };
  }

  const clockState = clockGuard.evaluate(nowTs);
  if (clockState.rollbackDetected) {
    return { valid: false, code: 'CLOCK_ROLLBACK_DETECTED', meta };
  }

  if (typeof meta.issued_at !== 'number' || meta.issued_at > clockState.trustedTime + 60000) {
    return { valid: false, code: 'BUNDLE_NOT_YET_VALID', meta };
  }

  if (typeof meta.expires_at !== 'number' || clockState.trustedTime > meta.expires_at) {
    return { valid: false, code: 'BUNDLE_EXPIRED', meta };
  }

  if (meta.tenant_id !== '*' && expectedTenantId !== '*' && meta.tenant_id !== expectedTenantId) {
    return { valid: false, code: 'TENANT_MISMATCH', meta };
  }

  let payload;
  try {
    const inflated = zlib.inflateRawSync(buf.subarray(14 + metaLen, 14 + metaLen + payloadLen));
    payload = JSON.parse(inflated.toString('utf8'));
  } catch (_) {
    return { valid: false, code: 'CORRUPT_PAYLOAD_DEFLATE' };
  }

  const bundleHash = crypto.createHash('sha256').update(buf).digest('hex');
  return {
    valid: true,
    code: 'VERIFIED',
    meta,
    payload,
    bundleHash,
    signatureHex: signature.toString('hex')
  };
}

// Оффлайн-валидатор для служб ИБ (CISO): сверяет канонический JCS-хэш квитанции
export function verifyExecutionProofOffline(proof) {
  if (!proof || proof.schema !== 'leocore.execution-proof.v1') {
    return { valid: false, reason: 'INVALID_PROOF_SCHEMA' };
  }
  const coreFields = {
    schema: proof.schema,
    sessionStatus: proof.sessionStatus,
    degradationReason: proof.degradationReason,
    timestamp: proof.timestamp,
    policyDomain: proof.policyDomain,
    policySignature: proof.policySignature,
    agentSignature: proof.agentSignature,
    feedHash: proof.feedHash,
    feedSignature: proof.feedSignature,
    adapterHash: proof.adapterHash,
    adapterSignature: proof.adapterSignature,
    sanitizedDomSha256: proof.sanitizedDomSha256,
    blockedInjectionsCount: proof.blockedInjectionsCount,
    executedStepsCount: proof.executedStepsCount,
    steps: proof.steps
  };
  const recomputed = crypto.createHash('sha256').update(canonicalJson(coreFields)).digest('hex');
  if (recomputed !== proof.executionChainSha256) {
    return { valid: false, reason: 'PROOF_TAMPERED_HASH_MISMATCH' };
  }
  return { valid: true, reason: 'JCS_PROOF_VERIFIED' };
}