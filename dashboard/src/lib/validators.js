import { getAddress, isAddress } from "ethers";

const MAX_PEM = 4096;
const MAX_URL = 512;

/** Center public key: one SPKI "PUBLIC KEY" PEM block. Private keys are refused outright. */
export function validatePublicKeyPem(input) {
  const pem = String(input || "").trim();
  if (!pem) return { ok: false, error: "Paste the center's public key (PEM)." };
  if (/PRIVATE KEY/.test(pem)) {
    return { ok: false, error: "This looks like a PRIVATE key. Never paste private keys here; use the center's PUBLIC key." };
  }
  if (pem.length > MAX_PEM) return { ok: false, error: `Public key is too long (max ${MAX_PEM} characters).` };
  const m = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n-----END PUBLIC KEY-----$/.exec(pem);
  if (!m) return { ok: false, error: 'Expected a PEM block from "-----BEGIN PUBLIC KEY-----" to "-----END PUBLIC KEY-----".' };
  const body = m[1].replace(/\s+/g, "");
  if (body.length < 200 || body.length % 4 !== 0) {
    return { ok: false, error: "The base64 body is too short or malformed for an RSA public key." };
  }
  return { ok: true, value: pem };
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Center endpoint: https, or http only for localhost / 127.0.0.1 / [::1]; no credentials. */
export function validateEndpointUrl(input) {
  const raw = String(input || "").trim();
  if (!raw) return { ok: false, error: "Enter the center's endpoint URL." };
  if (raw.length > MAX_URL) return { ok: false, error: `Endpoint URL is too long (max ${MAX_URL} characters).` };
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) return { ok: false, error: "Endpoint URL must not contain spaces or control characters." };
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "Endpoint is not a valid URL." };
  }
  if (url.username || url.password) return { ok: false, error: "Endpoint URL must not contain credentials." };
  if (url.protocol === "https:") return { ok: true, value: url.toString() };
  if (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname)) return { ok: true, value: url.toString(), local: true };
  return { ok: false, error: "Endpoint must use https://, or http:// only for localhost / 127.0.0.1." };
}

/** Address with EIP-55 checksum check. All-lowercase or all-uppercase input is accepted and checksummed. */
export function validateAddress(input) {
  const raw = String(input || "").trim();
  if (!raw) return { ok: false, error: "Enter an address." };
  if (!/^0x[0-9a-fA-F]{40}$/.test(raw)) return { ok: false, error: "An address is 0x followed by 40 hex characters." };
  const body = raw.slice(2);
  const mixedCase = body !== body.toLowerCase() && body !== body.toUpperCase();
  if (mixedCase && !isAddress(raw)) return { ok: false, error: "Checksum mismatch: the mixed-case address is mistyped." };
  try {
    const checksummed = getAddress(mixedCase ? raw : raw.toLowerCase());
    if (mixedCase && checksummed !== raw) return { ok: false, error: "Checksum mismatch: the mixed-case address is mistyped." };
    return { ok: true, value: checksummed };
  } catch {
    return { ok: false, error: "Checksum mismatch: the mixed-case address is mistyped." };
  }
}

/** Hosts that the /health probe must not reach unless explicitly allowed. */
export function classifyHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost")) return "loopback";
  if (h === "::1" || /^127\./.test(h) || h === "0.0.0.0" || h === "::") return "loopback";
  if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h)) return "private";
  if (/^169\.254\./.test(h) || /^fe[89ab][0-9a-f]:/.test(h)) return "link-local";
  if (/^f[cd][0-9a-f]{2}:/.test(h)) return "private";
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h)) return "private";
  if (/^::ffff:/.test(h)) return classifyHost(h.replace(/^::ffff:/, ""));
  if (h.endsWith(".local") || h.endsWith(".internal")) return "private";
  return "public";
}
