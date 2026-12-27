# Q2 walkthrough checklist

- [ ] Explain why the public Restful Booker API is not sufficient for custom nonce/HMAC replay controls.
- [ ] Show `POST /api/transactions` and identify the `Location` response header.
- [ ] Show extraction of challenge, server timestamp, salt, and previous digest.
- [ ] Explain the signed canonical request fields and raw-body preservation.
- [ ] Show first PUT succeeds with HTTP 200.
- [ ] Show exact duplicate packet returns HTTP 409 `REPLAY_DETECTED`.
- [ ] Show replay initiation delay is at most 150 ms.
- [ ] Explain the tampered-body and malformed-timestamp tests.
- [ ] State the in-memory / single-process limitation and production atomic-storage requirement.
- [ ] Show the source code and AI usage history honestly in the required video.
