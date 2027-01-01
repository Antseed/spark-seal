# Sealed inference on two DGX Sparks (experimental prototype)

DeepSeek-V4.1-Flash split over two Sparks. The head answers requests sealed in Antseed's colony-pool envelope
(end to end, v3); the second runs the follower rank.

**Status (2027-01-01):** this version runs on two DGX Sparks with both enforcing, upgraded from the one before
it: a client verified them and got an answer, and `@antseed/node`'s check passed. It has had no outside review.

**Through a pool.** Antseed's pool and buyers (with the release that adds the proof gate) each challenge this
service themselves and check the evidence against reference values of their own, before the pool admits a worker
and before a buyer encrypts anything. Antseed publishes no boot record yet, so until one is published or
configured, no pool admits the machine and no buyer sends it anything.

## What is checked

| Who | Checks | Does not check |
| --- | --- | --- |
| Buyer | The head: certified TPM, a chip the record names, boot (PCR 0, 2, 4, 7, 8, 9, 14), every program run and file root read, no measurement violations, both keys in PCR 15. That covers the head's code, engine settings and its record of the second machine. | The second machine directly. It relies on the head's measured code. |
| Head | The second, the same way, against the record of it in the head's initrd, **including its TPM chip**: before sending the secret, again before using it, again when the engine is up, and before every prompt. The key must stay the same; only before serving, a second machine that restarted and passes again is paired with anew. A record that names no chip accepts no machine. | |
| Second | Only itself (its one-way locks). | **Who sent the secret.** |

The second machine holds no user data, so it does not need to know the sender. A stranger on its
network can send it a secret first and act as rank 0: that wastes the boot (the real head is refused
until a reboot), runs the GPU for them, and exposes the follower's input parsing to them. It cannot
give them the real secret or any buyer data. Put port 8898 on the direct link only if you can.

## Keys: what is inside and what is not

| Key | Where | Why |
| --- | --- | --- |
| Service key, P-256, decrypts requests and answers | Inside: memory only, new each boot, hashed with the signing key into PCR 15 | It is what the evidence vouches for. |
| Signing key, P-256, signs each answer's usage receipt | Inside, beside the service key | The relaying worker can't read an answer: the receipt is how it knows what it is owed, and neither it nor the pool can make one. |
| TPM attestation key, ECDSA P-256 | In the TPM | Signs the quote. |
| Worker key (secp256k1): pool identity, signs the key certificate, receives earnings | **Outside**, with the Antseed worker | Inside it would be new every boot (a new worker each time, earnings left behind) or saved on a disk root can read. The certificate only says which worker claims a key; trust in the key comes from the TPM evidence. |

The pool connection, wallet and payments are all outside the measured boot.

Every answer carries `antseed_usage_receipt`, in the clear: the input, cached input and output tokens (all 0 when the
engine reported no usage), signed over
the worker, the payment channel, the request's ciphertext, the answer's ciphertext and the HTTP status. The
buyer checks it before paying, and the worker before counting what it is owed.

## Serving a Colony pool

The Antseed worker relays; it holds no decryption key. Run it on **another machine**. It takes the service only
at an address on its own machine, because it certifies whatever key the service answers, so tunnel to the head:

```bash
ssh -N -L 8898:127.0.0.1:8898 <user>@<head> &
antseed-pool-worker --pool "$(cat ~/.spark-pool-url)" --sealed-service 127.0.0.1:8898 \
  --services deepseek-v4.1-flash --concurrency 4 \
  --models deepseek-v4.1-flash=Mia-AiLab/DeepSeek-V4.1-Flash-1214-EXL3-v3-2.9bpw@<revision>
```

(`--sealed-service` needs an Antseed release that has it.) A worker on the head itself would add Node and its
native modules to the program log, so they would have to be part of the record.

The tunnel keeps out whoever is on the network between the two machines. It does not stop another program on
either machine, or whoever administers the head, from answering with a key of its own: only the TPM evidence
says a key is the sealed one.

The service on port 8898 takes JSON lines, one request per connection. Every request names the protocol
version, `"v": 3`; to any other, or none, the service answers `{"error": "unsupported_version", "v": 3}` and
does nothing else, so the service and whatever calls it (`verify.py`, the Antseed worker) are updated together.

| `op` | Reply |
| --- | --- |
| `identity`, `attest` | The `PlatformIdentity` and `PlatformEvidence` of `@antseed/node`, field for field |
| `key` (head) | `serviceKey`, `signingKey`, `serving` |
| `e2e` (head): `worker`, `key`, `check`, `body` (base64 sealed request) | `accepted`; `status`, `contentType`; `data` (base64 sealed bytes) lines; `end`. `error` at any point |
| `status` | What the service is doing |

A caller keeps its side of the connection open until the reply ends: closing it, even only for writing, means
it left, and the work for it is stopped, a check of the second machine it was waiting on included. TCP gives
the service no other sign that a caller is gone, and Antseed's worker keeps its side open
(`test/check-relay.mjs` runs that client against the service).

The service holds at most 40 connections, and closes one past that before reading it. A request line has
120 seconds to arrive in full, and at most 32 sealed requests run or wait at once (`busy` past that).

It cannot check the buyer's signature or payment, so it serves whoever can reach the port. That costs GPU time,
not privacy: only the holder of a request's ephemeral key can open its answer. Keep the port off the internet.

## How it starts

Everything the service trusts is in the **initrd**, which GRUB measures into PCR 9: `server.py`,
`verify.py`, `e2e.py`, this machine's TPM intermediate certificate, `seal.sh`, `guard`, `shortcuts.txt`, `ima-policy`, the engine settings, and on the head the
second machine's record and the maker's certificates. They are unpacked to `/run/sealed-code` (reads
there are never excused) and read before anyone can log in. The unit is written to
`/run/systemd/system.control`; an empty read-only tmpfs covers `/etc/systemd/system.control`.

The second's record describes only the second, and nothing on the second depends on the head, so there
is no loop: second's state → head's initrd → head's PCR 9 → the buyer's record of the head.

With `/etc/sealed-enforce` in the initrd, sysinit *requires* the service and a failure force-reboots.
A missing, slow or refused second machine is **not** a failure: the head's service is up before it
looks for it, retries, and only reports. Engine crashes and memory kills do not reboot either.

### What a sealed boot switches off

The record must still hold hours later, and no log line may be a violation (a file open for writing while root
read it covers neither name nor content, so the check refuses it). Nothing is excluded from measurement; the
initrd stops the writers instead, all through `/run`, so `sealed.off` or `uninstall.sh` brings everything back.

| On every sealed boot | |
| --- | --- |
| Masked | cron, anacron, every systemd timer on the system disk, unattended-upgrades, dpkg backup, logrotate, man-db, apport, snapd, the desktop (display manager), DGX Dashboard (it checks for updates through PackageKit), PackageKit, apt news, fwupd, Docker and containerd, rsyslog |
| `/run/utmp` | Points at `/dev/null`, so `who` shows nobody |
| Login banner | `pam_motd` is taken out of the `sshd` and `login` PAM files (bind mounts) |

| On an enforcing boot also | |
| --- | --- |
| Journal | `Storage=none`: **`journalctl` is empty.** Use `verify.py status HOST`, and `sudo dmesg` for printed lines |

A sealed boot also cannot upgrade a package that replaces `/etc/pam.d/sshd` or `login`: uninstall, or boot
with `sealed.off`, to update.

This list covers the violations seen so far (motd, utmp, journal and other logs).

Both `engine-*.json` files set `NCCL_DEBUG=WARN` to disable TensorFold's capture of NCCL output to a file in
`/tmp`. Without this setting, TensorFold reads the capture file while NCCL still has it open for writing,
causing a measurement violation.
`verify.py enroll` names every file that still has one and records nothing until they are gone.

## Before you start

On both Sparks:

- TPM on in firmware, Secure Boot on. Kernel line:
  `ima_policy=tcb ima_hash=sha256 lsm=landlock,lockdown,yama,integrity,apparmor,bpf`
- `python3-cryptography tpm2-tools clang libbpf-dev` installed.
- The engine in `/opt/sealed-tp2/{bin,lib,share}`: TensorFold 83b5b7f with the usual patches, then
  `0900-tp-encrypt-link.patch`, then `0901-rank-secret-fd.patch`, libraries in `lib/`.
- Model, Engram shards, assets and a **complete** prepared folder at the paths in `engine-*.json`
  (never written: `TF_DSV41_PREPARED_WRITE=0`).
- Check HCA and interface names in `engine-*.json`, and `peer` in `engine-head.json`.
- `shortcuts.txt`, identical on both machines: see "Files you create yourself".
- `ref/leaf.cer` on each Spark: that machine's own TPM intermediate certificate (below). It can differ between
  the two, and the other machine's is refused as "not from the chip maker": the issuer printed by
  `sudo tpm2_nvread 0x01c00002 | openssl x509 -inform der -noout -issuer` must be the subject of that file.
- `ref/root.cer`, the maker's root (Nuvoton `NPCTxxx ECC521 RootCA`), ships in this folder. The machine you
  `enroll` from and the head both need it.
- Each machine's TPM chip id, read on the machine itself (`sudo tpm2_nvread 0x01c00002 | openssl x509 -inform
  der -noout -fingerprint -sha256`): `enroll` prints the one it records, and it must be that one.
- **A way back in (below), tried on both machines.**
- An older version installed? Its records name no TPM chip and are refused: delete `good-boot.json` files and
  start at 1.

## Bring-up, in order

`H` head, `S` second, `L` the laptop that keeps the records. **Enforce** means, on that machine:

```bash
sudo touch /etc/sealed-enforce && sudo update-initramfs -u && sudo update-grub && sudo reboot
```

**Restart both**, everywhere below, means `sudo reboot` on S and then at once on H, without waiting in between.
A head that is up first and paired with S's old boot pairs again once S is back, if it has not served yet. An old
head that is still waiting to pair, or still loading, must not be left up: it could hand S's new boot its one secret
before H restarts.

1. **S:** `./install.sh second && sudo reboot` (not enforcing). `systemctl is-active sealed` must say
   `active`; if not, `journalctl -u sealed` and fix before going on.
2. **S:** enforce. Check `active` again.
3. **L:** `python3 verify.py --ref ref-second enroll S`.
4. **L → H:** copy `ref-second/` into this folder on H.
5. **H:** `./install.sh head` (not enforcing), then restart both. Check `active` on both.
6. **L:** `python3 verify.py status H` until `serving` or `stopped`.
7. The first time it stops: the follower engine read files the record lacks. **Before rebooting S**, read
   the names, run the `enroll S` command of step 3 again (it adds to the record), then repeat 4 to 6.
   Expect two or three rounds. A stop always needs both machines restarted.
8. **H:** once `serving`, enforce, but leave out the final `reboot`: restart both instead. Wait for `serving`.
9. **Worker machine:** open the SSH tunnel to H ([below](#serving-a-colony-pool)) and leave it open. A login
   adds what it reads and runs to H's program log, so it has to be there before H is recorded.
10. **L:** `rm -f ref/good-boot.json; python3 verify.py enroll H`.
11. **L:** `python3 verify.py run H "prompt" 300`. If it refuses files read while serving the first
    request, look at them, enroll again, rerun.
12. **L:** `node ../test/check-evidence.mjs H ref/good-boot.json <built antseed checkout>` must say `VERIFIED`:
    the same check an Antseed buyer's code runs.
13. **Worker machine:** start the worker on that tunnel. If the tunnel drops, open it again the same way and run
    step 11 once more: a repeated login reads nothing new, and the check says so if it did.

`good-boot.json` is `@antseed/node`'s reference: `{chips, bootPcrs, files: [[path, digest, executed]], dataPaths}`.
`enroll` adds to the file; delete it to start over. Log in to a Spark after recording and what you run is new:
the check refuses until a reboot.

Plugging or unplugging a monitor or keyboard can run a program too (Ubuntu's console setup): leave them alone
while recording and afterwards.

Records hold only for enforcing boots. After any rebuild of S's initrd (kernel or driver update, a new
`install.sh`): redo the whole list, through enrolling H again and verifying it, since H's initrd carries S's
record. Then give pools and buyers H's new `good-boot.json` before the worker serves again. `install.sh`
always turns enforcement off, so start from the machine's step.
Records come from the owner's machines; a real buyer needs ones published independently.

## Upgrading from an earlier version

This version is not compatible with the one before it: the service answers only requests that name protocol
version 3, the two machines must run the same code to pair, and records of a good boot made before it are
refused. There is no mixed state that serves. Take the service out of use, upgrade everything, enroll again:

1. **Worker machine:** stop the Antseed worker, so no buyer is sent here. Keep the old checkout of this folder
   on L, H and S until step 6 passes (copy it aside, or note its commit).
2. **H, then S:** `sudo rm /etc/sealed-enforce && sudo update-initramfs -u && sudo reboot`. Neither machine
   force-reboots on a failure from here on.
3. **L, H, S, and the worker machine:** update this whole folder, not single files: `verify.py` needs the
   `e2e.py` beside it. Update the Antseed worker to a release that names the protocol version.
4. **L:** delete `ref/good-boot.json` and `ref-second/`. They are in the old format and name no TPM chip.
5. Follow [Bring-up, in order](#bring-up-in-order) from step 1. Both machines are enrolled again, which is
   also where you check that each record names the chip of the machine in front of you.
6. **L:** steps 11 and 12 of the bring-up must pass before the worker is started again.

**Going back.** Until step 6 passes, the old version is one install away: on H and S, in the old checkout, run
`./install.sh <role> && sudo reboot` (without `/etc/sealed-enforce`), put the old records back on L, and use the
old `verify.py`. If a machine will not boot, see the next section. After step 6, going back is the same steps
in the old checkout, with its own enrollment.

The upgrade has been run on hardware once; going back has not. Have a display and keyboard to move to
whichever machine is about to reboot enforcing.

## If it will not boot

DGX OS has GRUB timeout 0: there is **no boot menu** and no editing the kernel line at the keyboard. A
broken enforcing boot reboots in a loop and needs **network rescue** (firmware, Save & Exit, Boot
Override, PXE, from a machine serving a `grub.cfg` that boots the installed kernel with `sealed.off`)
or a USB rescue stick. Afterwards put the disk first again with `efibootmgr -o`. `sealed.off` changes the
boot record, so checks refuse. What can break a working enforcing boot: a package update that adds a
shortcut into a changing folder, or breaks Python, `cryptography` or the TPM tools. Stop automatic
updates. To update a PAM package, removing `/etc/sealed-enforce` is not enough, since a non-enforcing sealed
boot still covers `/etc/pam.d/sshd` and `login`: boot with `sealed.off`, or uninstall and reboot, first.

## Undo

- Stop enforcing, keep the service: `sudo rm /etc/sealed-enforce && sudo update-initramfs -u && sudo reboot`.
- Remove everything: run `./uninstall.sh`. It drops the initrd parts for every kernel and the installed files.
  If the IMA policy in place is still the one `install.sh` wrote, it restores the earlier one or removes it.
  After an upgrade from an install that did not record what was there before, it leaves the policy and says so.
  The kernel line is yours: take the sealed settings out by hand, run `sudo update-grub`, then reboot.
  `/opt/sealed-tp2` and the models stay.
- A boot that loops: rescue with `sealed.off` (above), then either of these.

## Limits

- No outside review.
- A boot script that only sometimes runs can make the check refuse; look at what it is, then record again.
- Tested as root against each machine's own engine: reading memory, shared memory maps, a debugger, the GPU debugger, performance sampling, and disabling the service and rebooting. All blocked or had no effect; the pair re-paired and verified after the reboot. Still no outside review, and GPU driver routes beyond the debugger (UVM tools and similar) were not probed on this two-machine setup.
- Code loaded during a request is only seen at the next check.
- `/var` and `/run` data is not checked, including the calibration cache in `/run/sealed/calib`.
- NCCL still opens its own sockets between the machines. GPU driver routes and physical attacks on
  memory or the TPM's wires are not covered. Not audited.

## Files you create yourself

- `shortcuts.txt`: run `sudo ../list-shortcuts.py` on both Sparks and put the union in this file, on both.
- `ref/leaf.cer` on each Spark: its TPM certificate names the maker's intermediate under "CA Issuers"
  (`sudo tpm2_nvread 0x01c00002 | openssl x509 -inform der -noout -text`); download that file (DER). The two
  machines may differ. The service sends it with the evidence, and the checker requires it to chain to `ref/root.cer`.

## Tests (no hardware)

```bash
python3 ../test/test_spark.py && python3 ../test/test_e2e.py      # needs python3-cryptography
ANTSEED_REPO=<built checkout> python3 ../test/test_spark.py       # also judged by @antseed/node
node ../test/check-vectors.mjs <built checkout>                   # TypeScript opens what e2e.py sealed
```
