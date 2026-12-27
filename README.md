# Frugal Testing — Q2 Replay Security Lab

A localized API security testbed for the assignment **“Cryptographic Replay Testing, Stateful Nonces & Hash-Chain API Chaining.”** It deliberately implements the challenge-token and HMAC controls that a generic public mock API does not provide.

## What this demonstrates

1. **Dynamic sequence chaining:** POST creates a transaction. The client obtains its ID from the `Location` response header; no ID is hardcoded.
2. **Server challenge:** the POST response issues a cryptographically random challenge, server timestamp, salt sequence, and previous-chain digest.
3. **HMAC-SHA512:** the client signs the exact raw PUT body plus method, path, microsecond client timestamp, server timestamp, challenge, salt, and previous digest.
4. **One-time state:** a valid request consumes its challenge and request ID before the transaction is mutated.
5. **Replay attempt:** the demo immediately resends the exact same body and identical authentication headers. The expected response is HTTP 409 `REPLAY_DETECTED`.
6. **High-risk alert:** if the duplicate receives a success response, the demo prints a high-risk data-mutation vulnerability alert and exits non-zero.

## Requirements

- Node.js 20 or later (tested design targets Node.js 24)
- npm

## Setup — Windows PowerShell

```powershell
# From the extracted project directory
Copy-Item .env.example .env
notepad .env
```

Replace `HMAC_SECRET` in `.env` with a random secret of at least 32 characters. Do not commit `.env`.

Then:

```powershell
npm install
npm test
npm run demo
```

To run the API independently:

```powershell
npm start
```

Open `http://localhost:5050/health`. Stop the server with `Ctrl+C`.

## Expected demo result

- POST transaction: HTTP 201
- First authenticated PUT: HTTP 200
- Identical replay: HTTP 409 `REPLAY_DETECTED`
- Replay initiation delay: no more than 150 ms after the first PUT response completes

The test suite also checks dynamic response headers, body-tampering rejection, malformed timestamps, and constant-time MAC comparison.

## Protocol sketch

```text
Automation client                  Local API
       |                               |
       | POST /api/transactions        |
       |------------------------------>|
       | 201 + Location + challenge    |
       |<------------------------------|
       |                               |
       | Build raw body + timestamp    |
       | HMAC-SHA512 over canonical    |
       | request context               |
       |                               |
       | PUT + X-Frugal-Mac            |
       |------------------------------>|
       | Verify context, MAC, freshness|
       | Consume nonce/request ID      |
       | Mutate transaction            |
       | 200 OK                        |
       |<------------------------------|
       |                               |
       | Exact same PUT packet         |
       |------------------------------>|
       | Detect consumed request ID    |
       | 409 REPLAY_DETECTED           |
       |<------------------------------|
```

## Security design notes

- **Raw-body integrity:** Express raw-body parsing preserves the exact bytes used in signature generation and verification.
- **Unambiguous canonicalization:** each signed field is length-prefixed before joining, preventing delimiter ambiguity.
- **MAC verification:** HMAC-SHA512 is compared using Node's `timingSafeEqual` after strict hexadecimal validation.
- **Freshness:** a 16-digit epoch-microsecond timestamp is checked against a configurable clock-skew window.
- **Nonce lifecycle:** the server-issued challenge is single-use and expires after a configurable TTL.
- **Replay identity:** a random request ID is consumed once. The identical replay is recognized as a replay and returns a specific 409 code.
- **Hash-chain context:** the server issues a previous digest (`GENESIS` for the initial transaction); it is included in the signed canonical request. The successful update records a digest derived from the consumed request ID and MAC.

## Important limitations / production hardening

This is an educational, single-process local mock service, not a payment processor. In-memory maps do not survive restarts and do not coordinate multiple server instances. A production implementation must enforce nonce/request-ID uniqueness with a durable atomic operation (for example, a database unique constraint or Redis `SET NX` with expiry), persist transaction state, protect and rotate secrets using a secret manager, use TLS, define key ownership/rotation, add structured audit logs, and test concurrent requests across multiple instances.

## Project structure

```text
FrugalTesting_Q2_ReplaySecurity/
├── src/
│   ├── crypto.js
│   └── server.js
├── scripts/
│   └── run-demo.js
├── test/
│   └── security.test.js
├── .env.example
├── .gitignore
├── package.json
└── README.md
```

## Before recording your assignment walkthrough

1. Run `npm test` and `npm run demo`; show the actual terminal output.
2. Show the source tree and explain the POST → challenge extraction → HMAC → PUT → replay sequence.
3. Explain why the exact raw body and all signed headers must remain unchanged in the replay.
4. Explain the difference between this local in-memory demonstration and production-grade distributed replay protection.
5. Show your AI prompt/debugging history as requested by the assignment. Be transparent about assistance used and make sure you can explain every line you submit.
