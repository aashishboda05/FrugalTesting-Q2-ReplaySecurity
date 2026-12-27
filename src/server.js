
import "dotenv/config";
import express from "express";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import crypto from "node:crypto";
import { createMac, safeEqualHex, sha256 } from "./crypto.js";

export function createApp(config = {}) {
  const secret = config.secret ?? process.env.HMAC_SECRET;
  const challengeTtlMs = Number(
    config.challengeTtlMs ?? process.env.CHALLENGE_TTL_MS ?? 60000
  );
  const maxClockSkewMs = Number(
    config.maxClockSkewMs ?? process.env.MAX_CLOCK_SKEW_MS ?? 30000
  );

  if (!secret || Buffer.byteLength(secret) < 32) {
    throw new Error("HMAC_SECRET must contain at least 32 bytes.");
  }

  const app = express();
  const transactions = new Map();
  const challenges = new Map();
  const usedRequestIds = new Set();

  app.use(express.raw({ type: "application/json", limit: "32kb" }));

  const fail = (res, status, code, message) =>
    res.status(status).json({ success: false, code, error: message });

  function parseBody(req) {
    try {
      if (!Buffer.isBuffer(req.body)) return null;
      const rawBody = req.body.toString("utf8");
      return { rawBody, body: JSON.parse(rawBody) };
    } catch {
      return null;
    }
  }

  function issueChallenge(id, previousDigest) {
    const challenge = crypto.randomBytes(32).toString("hex");
    const salt = crypto.randomBytes(16).toString("hex");
    const serverTimestamp = Date.now().toString();

    const state = {
      challenge,
      salt,
      serverTimestamp,
      previousDigest,
      expiresAt: Date.now() + challengeTtlMs
    };

    challenges.set(id, state);
    return state;
  }

  function setChallengeHeaders(res, state) {
    res.set({
      "X-Frugal-Challenge": state.challenge,
      "X-Frugal-Server-Timestamp": state.serverTimestamp,
      "X-Frugal-Salt": state.salt,
      "X-Frugal-Previous-Digest": state.previousDigest
    });
  }

  function validTransactionPayload(body) {
    return (
      typeof body.amount === "number" &&
      Number.isFinite(body.amount) &&
      body.amount > 0 &&
      typeof body.currency === "string" &&
      /^[A-Z]{3}$/.test(body.currency)
    );
  }

  app.get("/health", (_req, res) => {
    res.json({
      success: true,
      service: "Frugal Q2 Replay Security Lab",
      status: "healthy"
    });
  });

  // POST: create a transaction and issue its initial challenge.
  app.post("/api/transactions", (req, res) => {
    const parsed = parseBody(req);

    if (!parsed) {
      return fail(res, 400, "INVALID_JSON", "A valid JSON body is required.");
    }

    if (!validTransactionPayload(parsed.body)) {
      return fail(
        res,
        422,
        "VALIDATION_ERROR",
        "amount must be positive and currency must be a 3-letter uppercase code."
      );
    }

    const id = crypto.randomUUID();

    transactions.set(id, {
      id,
      amount: parsed.body.amount,
      currency: parsed.body.currency,
      status: "CREATED",
      version: 0,
      lastRequestDigest: "GENESIS"
    });

    const state = issueChallenge(id, "GENESIS");

    res.set("Location", `/api/transactions/${id}`);
    setChallengeHeaders(res, state);

    return res.status(201).json({
      success: true,
      transactionId: id,
      status: "CREATED"
    });
  });

  // PUT: authenticate, consume the current challenge, update and advance the chain.
  app.put("/api/transactions/:id", (req, res) => {
    const id = req.params.id;
    const transaction = transactions.get(id);
    const challengeState = challenges.get(id);

    if (!transaction || !challengeState) {
      return fail(
        res,
        404,
        "TRANSACTION_NOT_FOUND",
        "Transaction does not exist."
      );
    }

    const parsed = parseBody(req);

    if (!parsed) {
      return fail(res, 400, "INVALID_JSON", "A valid JSON body is required.");
    }

    const clientTimestamp = req.get("X-Frugal-Timestamp");
    const challenge = req.get("X-Frugal-Challenge");
    const serverTimestamp = req.get("X-Frugal-Server-Timestamp");
    const salt = req.get("X-Frugal-Salt");
    const previousDigest = req.get("X-Frugal-Previous-Digest");
    const requestId = req.get("X-Frugal-Request-Id");
    const receivedMac = req.get("X-Frugal-Mac");

    if (
      ![
        clientTimestamp,
        challenge,
        serverTimestamp,
        salt,
        previousDigest,
        requestId,
        receivedMac
      ].every(Boolean)
    ) {
      return fail(
        res,
        400,
        "MISSING_AUTH_HEADERS",
        "One or more X-Frugal authentication headers are missing."
      );
    }

    if (usedRequestIds.has(requestId)) {
      return fail(
        res,
        409,
        "REPLAY_DETECTED",
        "Replay attack detected: request identifier was already consumed."
      );
    }

    if (Date.now() > challengeState.expiresAt) {
      return fail(
        res,
        401,
        "CHALLENGE_EXPIRED",
        "The server challenge has expired."
      );
    }

    if (
      challenge !== challengeState.challenge ||
      serverTimestamp !== challengeState.serverTimestamp ||
      salt !== challengeState.salt ||
      previousDigest !== challengeState.previousDigest ||
      previousDigest !== transaction.lastRequestDigest
    ) {
      return fail(
        res,
        401,
        "CHALLENGE_MISMATCH",
        "Challenge or hash-chain context does not match server state."
      );
    }

    if (!/^\d{16}$/.test(clientTimestamp)) {
      return fail(
        res,
        400,
        "INVALID_TIMESTAMP",
        "Client timestamp must be a 16-digit epoch-microsecond value."
      );
    }

    let timestampMs;

    try {
      timestampMs = Number(BigInt(clientTimestamp) / 1000n);
    } catch {
      return fail(
        res,
        400,
        "INVALID_TIMESTAMP",
        "Client timestamp is malformed."
      );
    }

    if (
      !Number.isSafeInteger(timestampMs) ||
      Math.abs(Date.now() - timestampMs) > maxClockSkewMs
    ) {
      return fail(
        res,
        401,
        "CLOCK_SKEW",
        "Client timestamp is outside the permitted clock-skew window."
      );
    }

    const expectedMac = createMac(secret, {
      method: "PUT",
      path: `/api/transactions/${id}`,
      rawBody: parsed.rawBody,
      clientTimestamp,
      serverTimestamp,
      challenge,
      salt,
      previousDigest,
      requestId
    });

    if (!safeEqualHex(receivedMac, expectedMac)) {
      return fail(
        res,
        401,
        "MAC_INVALID",
        "HMAC-SHA512 authentication failed."
      );
    }

    if (!validTransactionPayload(parsed.body)) {
      return fail(
        res,
        422,
        "VALIDATION_ERROR",
        "Update payload is invalid."
      );
    }

    // Synchronous state transition: atomic within this Node.js process.
    usedRequestIds.add(requestId);

    const newDigest = sha256(
      `${previousDigest}:${requestId}:${receivedMac}`
    );

    transaction.amount = parsed.body.amount;
    transaction.currency = parsed.body.currency;
    transaction.status = "UPDATED";
    transaction.version += 1;
    transaction.lastRequestDigest = newDigest;

    // The next request must use this newly issued chain digest.
    const nextChallenge = issueChallenge(id, newDigest);
    setChallengeHeaders(res, nextChallenge);

    return res.status(200).json({
      success: true,
      message: "Transaction updated",
      transaction
    });
  });

  app.use((_req, res) =>
    fail(res, 404, "NOT_FOUND", "Route not found.")
  );

  return app;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  const port = Number(process.env.PORT ?? 5050);
  const app = createApp();

  app.listen(port, () => {
    console.log(`Q2 Replay Security Lab listening at http://localhost:${port}`);
  });
}
