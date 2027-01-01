# Changelog

## Unreleased

- Two Sparks: a second machine that restarts before the head has served is paired with again, under a new secret,
  once its new boot passes every check. It used to stop the head until both were restarted.
- A sealed boot also masks DGX Dashboard, PackageKit, apt news and fwupd. The dashboard's update check ran `apt`
  after the record was made, and the proof of that boot was refused from then on.
- Two Sparks: the engine sets `NCCL_DEBUG=WARN`, so TensorFold no longer captures NCCL's log in `/tmp`.
  Reading that log while NCCL held it open was a measurement violation, and the head stopped serving.
- A sealed boot masks every systemd timer. One that fired after the record was made, such as the weekly
  `fstrim` or sysstat's 10-minute collection, could run an unrecorded program and stop the service.

### Two Sparks: Antseed's envelope, receipts and chip pinning

- **Breaking:** the service speaks only Antseed's v3 envelope. The `chat` operation is gone and `identity`
  replies with `ekCertificate` and `akPublic`. Every request now names the protocol version (`"v": 3`), and a
  caller of another version is answered `unsupported_version`. Update the whole `two-spark/` folder wherever
  `verify.py` runs, together with the service: `verify.py` needs the `e2e.py` beside it.
- The service speaks Antseed's colony-pool end-to-end envelope (v3) with a P-256 key.
- Each boot makes a second key that signs a usage receipt for every complete sealed answer, with zero token
  counts when the engine reports no usage. PCR 15 records both keys, and `attest` and `key` answer with
  `signingKey`.
- The service holds at most 32 sealed requests at once and answers `busy` past that. It holds at most 40
  connections, closing one past that unread, and gives a request line 120 seconds to arrive.
- A caller that leaves while its request waits on a check of the second machine ends that check, and such a
  check reaches the second machine within 5 seconds and then uses a 60-second socket timeout. A stream event
  over 4,194,304 decoded characters ends the answer unsigned, and a comment after `[DONE]` is left out.
- `verify.py` gives a whole reply one deadline, and the head's status keeps the first reason it stopped.
- A policy that was a symbolic link before the install is put back as that link by `uninstall.sh`.
- An event after a stream's `[DONE]` ends the answer without a receipt, so a late usage report cannot raise
  what a finished answer is owed.
- `verify.py enroll` refuses a boot that measured no initrd (PCR 9) or recorded no programs, and leaves the
  record it had.
- A record of a good boot names the machine's TPM chip (`chips`). The head gives its secret only to the second
  machine it has a chip for. **Records made before this are refused: delete them and enroll both machines again.**
- A sealed boot stops the services and log writers that would change the record.
- A stream is marked complete only after the engine's `[DONE]` event and every byte it declared. A buffered
  answer is checked against its declared length, and a successful one must parse as JSON. A caller that hangs
  up stops the engine's work.
- `ref/root.cer` is shipped. On the head, `install.sh` checks it and the second machine's record before changing
  anything. `uninstall.sh` leaves a measurement policy changed after the install, and run twice keeps the one it
  restored.
