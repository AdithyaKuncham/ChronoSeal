import { classifyHost, validateEndpointUrl } from "./validators.js";

/**
 * Opt-in /health probe of the CONNECTED center's own endpoint (CENTER view only).
 * - Never sends credentials or headers (the center /status admin token is never used or stored).
 * - Refuses private and link-local hosts always; loopback only when allowLocal is true.
 * - A browser fetch failure (CORS, mixed content, offline) is reported as "blocked", not "down".
 */
export async function probeHealth(endpoint, { allowLocal = false, fetchImpl = globalThis.fetch, timeoutMs = 4000 } = {}) {
  const v = validateEndpointUrl(endpoint);
  if (!v.ok) return { status: "refused", detail: v.error };
  const url = new URL(v.value);
  const hostClass = classifyHost(url.hostname);
  if (hostClass === "private" || hostClass === "link-local") {
    return { status: "refused", detail: `Refused: ${url.hostname} is a ${hostClass} address.` };
  }
  if (hostClass === "loopback" && !allowLocal) {
    return { status: "refused", detail: `Refused: ${url.hostname} is a local address. Turn on "Allow localhost probe" to test a local center.` };
  }
  const healthUrl = new URL("/health", url.origin).toString();
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(healthUrl, {
      method: "GET",
      mode: "cors",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      signal: controller ? controller.signal : undefined,
    });
    return res.ok
      ? { status: "up", detail: `${healthUrl} answered HTTP ${res.status}.` }
      : { status: "down", detail: `${healthUrl} answered HTTP ${res.status}.` };
  } catch (err) {
    return {
      status: "blocked",
      detail: `Could not reach ${healthUrl} from the browser (blocked by CORS or mixed content, or unreachable). This does not prove the center is down.`,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
