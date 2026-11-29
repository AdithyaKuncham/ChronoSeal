/**
 * ChronoSeal Custodian Push Client
 *
 * Implements:
 * 1. Wire protocol payload construction with EIP-191 domain-separated signature.
 * 2. Signature verification helper to confirm custodian authenticity.
 * 3. Hardened HTTP/HTTPS transport client with SSRF defense, redirect rejection,
 *    timeouts, and response size bounds.
 */

const http = require("http");
const https = require("https");
const { ethers } = require("ethers");
const { validateEndpointUrl, createSafeLookup } = require("./ssrf");

function computeShareDigest(chainId, contractAddress, paperId, custodian, center, shareCiphertextBase64) {
  const ciphertextBytes = Buffer.from(shareCiphertextBase64, "base64");
  const ciphertextHash = ethers.sha256(ciphertextBytes);

  return ethers.solidityPackedKeccak256(
    ["uint256", "address", "bytes32", "address", "address", "bytes32"],
    [
      BigInt(chainId),
      ethers.getAddress(contractAddress),
      paperId,
      ethers.getAddress(custodian),
      ethers.getAddress(center),
      ciphertextHash
    ]
  );
}

async function createSignedSharePayload(signer, chainId, contractAddress, paperId, center, shareCiphertextBase64, sentAtBlockTimestamp) {
  const custodianAddress = await signer.getAddress();
  const digest = computeShareDigest(chainId, contractAddress, paperId, custodianAddress, center, shareCiphertextBase64);
  const signature = await signer.signMessage(ethers.getBytes(digest));

  return {
    version: "1.0",
    paperId,
    custodian: ethers.getAddress(custodianAddress),
    center: ethers.getAddress(center),
    shareCiphertext: shareCiphertextBase64,
    sentAtBlockTimestamp: Number(sentAtBlockTimestamp),
    signature
  };
}

function verifySharePayload(payload, chainId, contractAddress) {
  if (!payload || !payload.signature || !payload.custodian || !payload.center || !payload.shareCiphertext) {
    throw new Error("Invalid share payload structure");
  }

  const digest = computeShareDigest(
    chainId,
    contractAddress,
    payload.paperId,
    payload.custodian,
    payload.center,
    payload.shareCiphertext
  );

  const recovered = ethers.verifyMessage(ethers.getBytes(digest), payload.signature);
  const expected = ethers.getAddress(payload.custodian);

  if (ethers.getAddress(recovered) !== expected) {
    throw new Error(`Signature mismatch: recovered ${recovered}, expected custodian ${expected}`);
  }

  return {
    verified: true,
    custodian: expected,
    center: ethers.getAddress(payload.center),
    paperId: payload.paperId
  };
}

async function postShareToCenter(endpointUrl, payload, options = {}) {
  const {
    timeoutMs = 5000,
    maxResponseBytes = 65536,
    allowHttp = false,
    allowPrivateNetworks = false
  } = options;

  const parsedUrl = validateEndpointUrl(endpointUrl, { allowHttp, allowPrivateNetworks });
  const isHttps = parsedUrl.protocol === "https:";
  const transport = isHttps ? https : http;

  const jsonBody = JSON.stringify(payload);
  const bodyBuffer = Buffer.from(jsonBody, "utf8");

  const lookup = createSafeLookup({ allowPrivateNetworks });
  const agent = new transport.Agent({
    lookup,
    keepAlive: false,
    rejectUnauthorized: true, // TLS certificate verification NEVER disabled
  });

  return new Promise((resolve, reject) => {
    let timer = null;
    let timedOut = false;

    const reqOptions = {
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (isHttps ? 443 : 80),
      path: parsedUrl.pathname + parsedUrl.search,
      method: "POST",
      agent,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": bodyBuffer.length,
        "User-Agent": "ChronoSeal-Custodian/1.0",
        "Accept": "application/json"
      }
    };

    const req = transport.request(reqOptions, (res) => {
      // 1. Strict redirect check (Do NOT follow redirects)
      if (res.statusCode >= 300 && res.statusCode < 400) {
        req.destroy();
        return reject(new Error(`SSRF violation: Redirects are strictly prohibited (HTTP ${res.statusCode})`));
      }

      let receivedBytes = 0;
      const chunks = [];

      res.on("data", (chunk) => {
        receivedBytes += chunk.length;
        if (receivedBytes > maxResponseBytes) {
          req.destroy();
          return reject(new Error(`Response exceeded maximum allowed size of ${maxResponseBytes} bytes`));
        }
        chunks.push(chunk);
      });

      res.on("end", () => {
        if (timer) clearTimeout(timer);
        if (timedOut) return;

        const responseText = Buffer.concat(chunks).toString("utf8");

        if (res.statusCode !== 200) {
          return reject(
            new Error(`Center responded with HTTP ${res.statusCode}: ${responseText.slice(0, 200)}`)
          );
        }

        let parsedResponse;
        try {
          parsedResponse = JSON.parse(responseText);
        } catch (e) {
          return reject(new Error(`Center response was not valid JSON: ${responseText.slice(0, 100)}`));
        }

        if (parsedResponse.status !== "stored") {
          return reject(
            new Error(`Center returned unexpected response status: '${parsedResponse.status}' (expected 'stored')`)
          );
        }

        resolve({
          statusCode: res.statusCode,
          body: parsedResponse
        });
      });
    });

    req.on("error", (err) => {
      if (timer) clearTimeout(timer);
      if (timedOut) return;
      reject(err);
    });

    // Enforce timeout
    timer = setTimeout(() => {
      timedOut = true;
      req.destroy();
      reject(new Error(`Request to center '${endpointUrl}' timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    req.write(bodyBuffer);
    req.end();
  });
}

module.exports = {
  computeShareDigest,
  createSignedSharePayload,
  verifySharePayload,
  postShareToCenter,
};

