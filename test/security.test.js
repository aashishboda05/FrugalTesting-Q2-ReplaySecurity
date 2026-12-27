
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createServer } from "node:http";
import { createApp } from "../src/server.js";
import {
  createMac,
  createMicrosecondTimestamp,
  safeEqualHex,
  sha256
} from "../src/crypto.js";

const SECRET = "local-demo-secret-keep-at-least-32-bytes-long";

async function withServer(fn) {
  const server = createServer(createApp({ secret: SECRET }));
  await new Promise((resolve) =>
    server.listen(0, "127.0.0.1", resolve)
  );

  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    await fn(base);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

async function createContext(base) {
  const response = await fetch(`${base}/api/transactions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ amount: 100, currency: "INR" })
  });

  assert.equal(response.status, 201);

  const location = response.headers.get("location");
  const id = location.split("/").pop();

  return {
    id,
    path: `/api/transactions/${id}`,
    challenge: response.headers.get("x-frugal-challenge"),
    serverTimestamp: response.headers.get("x-frugal-server-timestamp"),
    salt: response.headers.get("x-frugal-salt"),
    previousDigest: response.headers.get("x-frugal-previous-digest")
  };
}

function createSignedRequest(context, amount) {
  const rawBody = JSON.stringify({ amount, currency: "INR" });
  const clientTimestamp = createMicrosecondTimestamp();
  const requestId = crypto.randomUUID();

  const mac = createMac(SECRET, {
    method: "PUT",
    path: context.path,
    rawBody,
    clientTimestamp,
    serverTimestamp: context.serverTimestamp,
    challenge: context.challenge,
    salt: context.salt,
    previousDigest: context.previousDigest,
    requestId
  });

  const headers = {
    "Content-Type": "application/json",
    "X-Frugal-Timestamp": clientTimestamp,
    "X-Frugal-Challenge": context.challenge,
    "X-Frugal-Server-Timestamp": context.serverTimestamp,
    "X-Frugal-Salt": context.salt,
    "X-Frugal-Previous-Digest": context.previousDigest,
    "X-Frugal-Request-Id": requestId,
    "X-Frugal-Mac": mac
  };

  return { rawBody, headers, requestId, mac };
}

async function sendPut(base, context, signed) {
  return fetch(`${base}${context.path}`, {
    method: "PUT",
    headers: signed.headers,
    body: signed.rawBody
  });
}

function nextContextFromResponse(context, response) {
  return {
    id: context.id,
    path: context.path,
    challenge: response.headers.get("x-frugal-challenge"),
    serverTimestamp: response.headers.get("x-frugal-server-timestamp"),
    salt: response.headers.get("x-frugal-salt"),
    previousDigest: response.headers.get("x-frugal-previous-digest")
  };
}

test("POST creates a transaction and returns dynamic challenge headers", async () => {
  await withServer(async (base) => {
    const context = await createContext(base);

    assert.ok(context.id);
    assert.ok(context.challenge);
    assert.ok(context.serverTimestamp);
    assert.ok(context.salt);
    assert.equal(context.previousDigest, "GENESIS");
  });
});

test("valid PUT succeeds and exact replay is rejected with HTTP 409", async () => {
  await withServer(async (base) => {
    const context = await createContext(base);
    const signed = createSignedRequest(context, 200);

    const first = await sendPut(base, context, signed);
    assert.equal(first.status, 200);

    const replay = await sendPut(base, context, signed);
    assert.equal(replay.status, 409);
    assert.equal((await replay.json()).code, "REPLAY_DETECTED");
  });
});

test("tampered request body fails HMAC validation", async () => {
  await withServer(async (base) => {
    const context = await createContext(base);
    const signed = createSignedRequest(context, 200);

    const response = await fetch(`${base}${context.path}`, {
      method: "PUT",
      headers: signed.headers,
      body: JSON.stringify({ amount: 999999, currency: "INR" })
    });

    assert.equal(response.status, 401);
    assert.equal((await response.json()).code, "MAC_INVALID");
  });
});

test("malformed client timestamp is rejected", async () => {
  await withServer(async (base) => {
    const context = await createContext(base);
    const signed = createSignedRequest(context, 200);

    const headers = {
      ...signed.headers,
      "X-Frugal-Timestamp": "12345"
    };

    const response = await fetch(`${base}${context.path}`, {
      method: "PUT",
      headers,
      body: signed.rawBody
    });

    assert.equal(response.status, 400);
    assert.equal((await response.json()).code, "INVALID_TIMESTAMP");
  });
});

test("hash chain advances after a successful PUT", async () => {
  await withServer(async (base) => {
    const firstContext = await createContext(base);
    const firstSigned = createSignedRequest(firstContext, 200);

    const firstResponse = await sendPut(base, firstContext, firstSigned);
    assert.equal(firstResponse.status, 200);

    const firstBody = await firstResponse.json();
    const expectedDigest = sha256(
      `${firstContext.previousDigest}:${firstSigned.requestId}:${firstSigned.mac}`
    );

    assert.equal(firstBody.transaction.lastRequestDigest, expectedDigest);

    const secondContext = nextContextFromResponse(
      firstContext,
      firstResponse
    );

    assert.equal(secondContext.previousDigest, expectedDigest);
    assert.notEqual(secondContext.challenge, firstContext.challenge);

    const secondSigned = createSignedRequest(secondContext, 300);
    const secondResponse = await sendPut(base, secondContext, secondSigned);

    assert.equal(secondResponse.status, 200);

    const secondBody = await secondResponse.json();
    assert.equal(secondBody.transaction.version, 2);
    assert.notEqual(
      secondBody.transaction.lastRequestDigest,
      expectedDigest
    );
  });
});

test("old hash-chain context cannot be reused after successful update", async () => {
  await withServer(async (base) => {
    const context = await createContext(base);
    const signed = createSignedRequest(context, 200);

    const first = await sendPut(base, context, signed);
    assert.equal(first.status, 200);

    const secondRequestWithOldContext = createSignedRequest(context, 300);
    const response = await sendPut(
      base,
      context,
      secondRequestWithOldContext
    );

    assert.equal(response.status, 401);
    assert.equal((await response.json()).code, "CHALLENGE_MISMATCH");
  });
});

test("constant-time comparison helper rejects unequal or malformed MACs", () => {
  const valid = "a".repeat(128);

  assert.equal(safeEqualHex(valid, valid), true);
  assert.equal(safeEqualHex(valid, "b".repeat(128)), false);
  assert.equal(safeEqualHex("not-a-mac", valid), false);
});
