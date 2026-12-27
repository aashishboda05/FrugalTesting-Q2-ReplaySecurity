
import "dotenv/config";
import crypto from "node:crypto";
import { createServer } from "node:http";
import { createApp } from "../src/server.js";
import { createMac, createMicrosecondTimestamp } from "../src/crypto.js";

const secret = process.env.HMAC_SECRET;

if (!secret || Buffer.byteLength(secret) < 32) {
  console.error("Set HMAC_SECRET in .env before running the demo.");
  process.exit(1);
}

const server = createServer(createApp({ secret }));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const baseUrl = `http://127.0.0.1:${server.address().port}`;

function log(label, value) {
  console.log(`${label.padEnd(30)} ${value}`);
}

function signRequest({ path, rawBody, challenge, serverTimestamp, salt, previousDigest }) {
  const clientTimestamp = createMicrosecondTimestamp();
  const requestId = crypto.randomUUID();

  const mac = createMac(secret, {
    method: "PUT",
    path,
    rawBody,
    clientTimestamp,
    serverTimestamp,
    challenge,
    salt,
    previousDigest,
    requestId
  });

  return {
    requestId,
    mac,
    rawBody,
    headers: {
      "Content-Type": "application/json",
      "X-Frugal-Timestamp": clientTimestamp,
      "X-Frugal-Challenge": challenge,
      "X-Frugal-Server-Timestamp": serverTimestamp,
      "X-Frugal-Salt": salt,
      "X-Frugal-Previous-Digest": previousDigest,
      "X-Frugal-Request-Id": requestId,
      "X-Frugal-Mac": mac
    }
  };
}

try {
  console.log("\n=== FRUGAL Q2: HASH-CHAIN & REPLAY SECURITY DEMO ===\n");

  // Step 1: Create transaction.
  const createResponse = await fetch(`${baseUrl}/api/transactions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ amount: 1250, currency: "INR" })
  });

  if (createResponse.status !== 201) {
    throw new Error(`POST failed: ${createResponse.status}`);
  }

  const location = createResponse.headers.get("location");
  const transactionId = location?.split("/").pop();

  if (!transactionId) {
    throw new Error("Transaction ID was not extracted from Location header.");
  }

  const path = `/api/transactions/${transactionId}`;

  let context = {
    challenge: createResponse.headers.get("x-frugal-challenge"),
    serverTimestamp: createResponse.headers.get("x-frugal-server-timestamp"),
    salt: createResponse.headers.get("x-frugal-salt"),
    previousDigest: createResponse.headers.get("x-frugal-previous-digest")
  };

  log("POST transaction", `HTTP ${createResponse.status}`);
  log("ID from Location header", transactionId);
  log("Initial chain digest", context.previousDigest);

  // Step 2: First authenticated PUT.
  const firstRawBody = JSON.stringify({ amount: 1499, currency: "INR" });

  const firstSigned = signRequest({
    path,
    rawBody: firstRawBody,
    ...context
  });

  const firstPut = await fetch(`${baseUrl}${path}`, {
    method: "PUT",
    headers: firstSigned.headers,
    body: firstSigned.rawBody
  });

  const firstBody = await firstPut.json();
  const firstCompletedAt = performance.now();

  if (firstPut.status !== 200) {
    throw new Error(`First PUT failed: ${JSON.stringify(firstBody)}`);
  }

  const nextContext = {
    challenge: firstPut.headers.get("x-frugal-challenge"),
    serverTimestamp: firstPut.headers.get("x-frugal-server-timestamp"),
    salt: firstPut.headers.get("x-frugal-salt"),
    previousDigest: firstPut.headers.get("x-frugal-previous-digest")
  };

  if (!nextContext.previousDigest ||
      nextContext.previousDigest === "GENESIS") {
    throw new Error("Hash-chain did not advance after the first PUT.");
  }

  log("First authenticated PUT", `HTTP ${firstPut.status}`);
  log("First transaction version", firstBody.transaction.version);
  log("Next chain digest", nextContext.previousDigest);

  // Step 3: Exact replay of the first packet.
  const replayStartedAt = performance.now();
  const replayDelay = replayStartedAt - firstCompletedAt;

  const replay = await fetch(`${baseUrl}${path}`, {
    method: "PUT",
    headers: firstSigned.headers,
    body: firstSigned.rawBody
  });

  const replayBody = await replay.json();
  const replayDuration = performance.now() - replayStartedAt;

  log("Replay initiated after", `${replayDelay.toFixed(2)} ms`);
  log("Replay response", `HTTP ${replay.status} (${replayBody.code})`);
  log("Replay request duration", `${replayDuration.toFixed(2)} ms`);

  if (replay.status === 200 || replay.status === 201) {
    throw new Error("HIGH-RISK VULNERABILITY: identical replay was accepted.");
  }

  if (replay.status !== 409 ||
      replayBody.code !== "REPLAY_DETECTED") {
    throw new Error(`Unexpected replay result: ${replay.status}`);
  }

  if (replayDelay > 150) {
    throw new Error(`Replay initiated outside the 150 ms window: ${replayDelay.toFixed(2)} ms`);
  }

  // Step 4: Second valid PUT using the new hash-chain context.
  const secondRawBody = JSON.stringify({ amount: 1750, currency: "INR" });

  const secondSigned = signRequest({
    path,
    rawBody: secondRawBody,
    ...nextContext
  });

  const secondPut = await fetch(`${baseUrl}${path}`, {
    method: "PUT",
    headers: secondSigned.headers,
    body: secondSigned.rawBody
  });

  const secondBody = await secondPut.json();

  if (secondPut.status !== 200) {
    throw new Error(`Second chained PUT failed: ${JSON.stringify(secondBody)}`);
  }

  log("Second chained PUT", `HTTP ${secondPut.status}`);
  log("Second transaction version", secondBody.transaction.version);

  console.log("\nPASS: replay rejected and hash-chain advanced successfully.");
} catch (error) {
  console.error("\nDEMO FAILED:", error.message);
  process.exitCode = 1;
} finally {
  await new Promise((resolve) => server.close(resolve));
}
