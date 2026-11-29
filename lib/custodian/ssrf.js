/**
 * ChronoSeal SSRF & URL Validation Module
 *
 * Enforces strict destination safety for off-chain HTTP pushes to exam center endpoints:
 * 1. Protocol: HTTPS only (HTTP allowed strictly for localhost when allowHttp is true).
 * 2. URL sanity: Rejects userinfo (user:pass@host).
 * 3. Network scope: Rejects loopback, private RFC-1918, link-local, cloud metadata,
 *    and multicast addresses unless allowPrivateNetworks is true.
 * 4. DNS Rebinding defense: Performs lookup-time IP verification via a custom DNS lookup wrapper.
 */

const dns = require("dns");
const net = require("net");

function isPrivateOrReservedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) {
    const parts = ip.split(".").map(Number);
    const [b0, b1] = parts;

    // 0.0.0.0/8 (Current network)
    if (b0 === 0) return true;

    // 10.0.0.0/8 (Private)
    if (b0 === 10) return true;

    // 100.64.0.0/10 (Carrier grade NAT)
    if (b0 === 100 && b1 >= 64 && b1 <= 127) return true;

    // 127.0.0.0/8 (Loopback)
    if (b0 === 127) return true;

    // 169.254.0.0/16 (Link-local / AWS & Cloud Metadata: 169.254.169.254)
    if (b0 === 169 && b1 === 254) return true;

    // 172.16.0.0/12 (Private)
    if (b0 === 172 && b1 >= 16 && b1 <= 31) return true;

    // 192.0.0.0/24 (IETF Protocol Assignments)
    if (b0 === 192 && b1 === 0 && parts[2] === 0) return true;

    // 192.0.2.0/24 (TEST-NET-1)
    if (b0 === 192 && b1 === 0 && parts[2] === 2) return true;

    // 192.168.0.0/16 (Private)
    if (b0 === 192 && b1 === 168) return true;

    // 198.18.0.0/15 (Network benchmark tests)
    if (b0 === 198 && (b1 === 18 || b1 === 19)) return true;

    // 198.51.100.0/24 (TEST-NET-2)
    if (b0 === 198 && b1 === 51 && parts[2] === 100) return true;

    // 203.0.113.0/24 (TEST-NET-3)
    if (b0 === 203 && b1 === 0 && parts[2] === 113) return true;

    // 224.0.0.0/4 (Multicast)
    if (b0 >= 224 && b0 <= 239) return true;

    // 240.0.0.0/4 (Reserved / Future use / Broadcast)
    if (b0 >= 240) return true;

    return false;
  } else if (family === 6) {
    const normalized = ip.toLowerCase();

    // Check for zone ID
    if (normalized.includes("%")) return true;

    // ::1 (IPv6 Loopback)
    if (normalized === "::1" || normalized === "0:0:0:0:0:0:0:1") return true;

    // :: (Unspecified)
    if (normalized === "::" || normalized === "0:0:0:0:0:0:0:0") return true;

    // 64:ff9b::/96 (NAT64 - RFC 6052) and 64:ff9b:1::/48 (Local-use NAT64 - RFC 8215)
    if (normalized.startsWith("64:ff9b:") || normalized.startsWith("0064:ff9b:")) return true;

    // 2002::/16 (6to4 - RFC 3056)
    if (normalized.startsWith("2002:") || normalized.startsWith("0x2002:")) return true;

    // 2001::/32 (Teredo - RFC 4380)
    if (normalized.startsWith("2001:0:") || normalized.startsWith("2001:0000:") || normalized.startsWith("2001::")) return true;

    // 2001:2::/48 (Benchmarking - RFC 5180)
    if (normalized.startsWith("2001:2:") || normalized.startsWith("2001:0002:")) return true;

    // 2001:db8::/32 (Documentation - RFC 3849)
    if (normalized.startsWith("2001:db8:") || normalized.startsWith("2001:0db8:")) return true;

    // 100::/64 (Discard-only - RFC 6666)
    if (
      normalized.startsWith("100::") ||
      normalized.startsWith("0100::") ||
      normalized.startsWith("100:0:") ||
      normalized.startsWith("0100:0:")
    ) {
      return true;
    }

    // IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (normalized.startsWith("::ffff:") || normalized.startsWith("0:0:0:0:0:ffff:")) {
      const rest = normalized.startsWith("::ffff:")
        ? normalized.substring(7)
        : normalized.substring(15);
      if (rest.includes(".")) {
        return isPrivateOrReservedIp(rest);
      }
      const hexParts = rest.split(":");
      if (hexParts.length === 2) {
        const high = parseInt(hexParts[0], 16);
        const low = parseInt(hexParts[1], 16);
        if (!Number.isNaN(high) && !Number.isNaN(low)) {
          const b0 = (high >> 8) & 0xff;
          const b1 = high & 0xff;
          const b2 = (low >> 8) & 0xff;
          const b3 = low & 0xff;
          return isPrivateOrReservedIp(`${b0}.${b1}.${b2}.${b3}`);
        }
      }
    }

    // fc00::/7 (Unique Local Address - ULA)
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true;

    // fe80::/10 (Link-local unicast)
    if (
      normalized.startsWith("fe8") ||
      normalized.startsWith("fe9") ||
      normalized.startsWith("fea") ||
      normalized.startsWith("feb")
    ) {
      return true;
    }

    // ff00::/8 (Multicast)
    if (normalized.startsWith("ff")) return true;

    return false;
  }

  // Not a valid IP string
  return false;
}

function validateEndpointUrl(urlString, options = {}) {
  const { allowHttp = false, allowPrivateNetworks = false } = options;

  let parsed;
  try {
    parsed = new URL(urlString);
  } catch (err) {
    throw new Error(`SSRF validation failed: Malformed endpoint URL '${urlString}'`);
  }

  // 1. Userinfo check
  if (parsed.username || parsed.password) {
    throw new Error(`SSRF validation failed: URL contains forbidden user credentials`);
  }

  const protocol = parsed.protocol.toLowerCase();
  let hostname = parsed.hostname.toLowerCase();

  // Strip trailing dots
  while (hostname.endsWith(".")) {
    hostname = hostname.slice(0, -1);
  }

  // 2. Protocol check
  const isLocalhostHost = hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";

  if (protocol === "http:") {
    if (!allowHttp) {
      throw new Error(`SSRF validation failed: Insecure HTTP protocol not permitted (must be HTTPS)`);
    }
    if (!isLocalhostHost) {
      throw new Error(`SSRF validation failed: HTTP is strictly restricted to localhost`);
    }
  } else if (protocol === "https:") {
    // HTTPS is allowed
  } else {
    throw new Error(`SSRF validation failed: Unsupported protocol '${protocol}'`);
  }

  // Check localhost / loopback when allowPrivateNetworks is false
  if (!allowPrivateNetworks && isLocalhostHost) {
    throw new Error(`SSRF validation failed: Localhost '${hostname}' is a private loopback address`);
  }

  // 3. Direct IP check (if hostname is an IP literal or scoped IPv6)
  let cleanHost = hostname.replace(/^\[/, "").replace(/\]$/, "");
  let hostWithoutZone = cleanHost;
  if (cleanHost.includes("%")) {
    hostWithoutZone = cleanHost.split("%")[0];
  }

  if (net.isIP(hostWithoutZone) || cleanHost.includes("%") || isPrivateOrReservedIp(cleanHost)) {
    if (!allowPrivateNetworks && (isPrivateOrReservedIp(hostWithoutZone) || isPrivateOrReservedIp(cleanHost) || cleanHost.includes("%"))) {
      throw new Error(`SSRF validation failed: IP '${cleanHost}' is a private or reserved network address`);
    }
  }

  return parsed;
}

function createSafeLookup(options = {}) {
  const { allowPrivateNetworks = false } = options;

  return function safeLookup(hostname, lookupOpts, callback) {
    if (typeof lookupOpts === "function") {
      callback = lookupOpts;
      lookupOpts = {};
    }

    dns.lookup(hostname, lookupOpts, (err, address, family) => {
      if (err) {
        return callback(err);
      }

      if (!allowPrivateNetworks) {
        if (isPrivateOrReservedIp(address)) {
          return callback(
            new Error(`SSRF DNS rebinding blocked: Hostname '${hostname}' resolved to private IP '${address}'`)
          );
        }
      }

      callback(null, address, family);
    });
  };
}

module.exports = {
  isPrivateOrReservedIp,
  validateEndpointUrl,
  createSafeLookup,
};

