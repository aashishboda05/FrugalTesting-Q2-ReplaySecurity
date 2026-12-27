
import crypto from "node:crypto";

export function createMicrosecondTimestamp(nowMs = Date.now()) {
  const epochMicroseconds =
    BigInt(nowMs) * 1000n + (process.hrtime.bigint() % 1000n);
  return epochMicroseconds.toString();
}

export function createCanonicalMessage({
  method,
  path,
  rawBody,
  clientTimestamp,
  serverTimestamp,
  challenge,
  salt,
  previousDigest,
  requestId
}) {
  // Length-prefixing prevents ambiguous field concatenation.
  const fields = [
    method.toUpperCase(),
    path,
    rawBody,
    clientTimestamp,
    serverTimestamp,
    challenge,
    salt,
    previousDigest ?? "GENESIS",
    requestId
  ];

  return fields
    .map((field) => {
      const value = String(field);
      return `${Buffer.byteLength(value, "utf8")}:${value}`;
    })
    .join("|");
}

export function createMac(secret, fields) {
  return crypto
    .createHmac("sha512", secret)
    .update(createCanonicalMessage(fields), "utf8")
    .digest("hex");
}

export function safeEqualHex(left, right) {
  if (
    typeof left !== "string" ||
    typeof right !== "string" ||
    !/^[a-f0-9]{128}$/i.test(left) ||
    !/^[a-f0-9]{128}$/i.test(right)
  ) {
    return false;
  }

  return crypto.timingSafeEqual(
    Buffer.from(left, "hex"),
    Buffer.from(right, "hex")
  );
}

export function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}
