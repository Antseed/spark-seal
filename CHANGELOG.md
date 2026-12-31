# Changelog

## Unreleased

### Two Sparks: Antseed's envelope, receipts and chip pinning

- **Breaking:** the service speaks only Antseed's v3 envelope. The `chat` operation is gone and `identity`
  replies with `ekCertificate` and `akPublic`, so update `verify.py` together with the service.
- The service speaks Antseed's colony-pool end-to-end envelope (v3) with a P-256 key.
- Each boot makes a second key that signs a usage receipt for every complete sealed answer, with zero token
  counts when the engine reports no usage. PCR 15 records both keys, and `attest` and `key` answer with
  `signingKey`.
- The service holds at most 32 sealed requests at once and answers `busy` past that.
- A record of a good boot names the machine's TPM chip (`chips`). The head gives its secret only to the second
  machine it has a chip for. **Records made before this are refused: delete them and enroll both machines again.**
- A sealed boot stops the services and log writers that would change the record.
- A stream is marked complete only after the engine's `[DONE]` event and every byte it declared. A buffered
  answer is checked against its declared length, and a successful one must parse as JSON. A caller that hangs
  up stops the engine's work.
- `ref/root.cer` is shipped. On the head, `install.sh` checks it and the second machine's record before changing
  anything. `uninstall.sh` leaves a measurement policy changed after the install, and run twice keeps the one it
  restored.
