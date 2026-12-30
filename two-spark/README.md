# Sealed inference on two DGX Sparks (experimental prototype)

DeepSeek-V4.1-Flash split over two Sparks. The head serves buyers; the second runs the follower rank.

**Status (2026-12-30):** ran on two DGX Sparks with both enforcing: they paired on their own after a reboot and a
client verified them and got answers. It has had no outside review and has not been attacked the way the
one-machine version was. The published copy differs slightly from what ran and has not been re-run.
The rank secret exists only in memory: the head makes it after checking the second machine's TPM
evidence, sends it encrypted to a key recorded at that boot, and each service hands it to its engine
on a socket (`TF_RANK_SECRET_FILE=fd:N`), which no other process can open.

## What is checked

| Who | Checks | Does not check |
| --- | --- | --- |
| Buyer | The head: certified TPM, boot (PCR 0, 2, 4, 7, 8, 9, 14), every program run and file root read, key in PCR 15. That covers the head's code, engine settings and its record of the second machine. | The second machine directly. It relies on the head's measured code. |
| Head | The second, the same way, against the record of it in the head's initrd: before sending the secret, again before using it, again when the engine is up, and before every prompt. The key must stay the same. | |
| Second | Only itself (its one-way locks). | **Who sent the secret.** |

The second machine holds no user data, so it does not need to know the sender. A stranger on its
network can send it a secret first and act as rank 0: that wastes the boot (the real head is refused
until a reboot), runs the GPU for them, and exposes the follower's input parsing to them. It cannot
give them the real secret or any buyer data. Put port 8898 on the direct link only if you can.

## How it starts

Everything the service trusts is in the **initrd**, which GRUB measures into PCR 9: `server.py`,
`verify.py`, `seal.sh`, `guard`, `shortcuts.txt`, `ima-policy`, the engine settings, and on the head the
second machine's record and the maker's certificates. They are unpacked to `/run/sealed-code` (reads
there are never excused) and read before anyone can log in. The unit is written to
`/run/systemd/system.control`; an empty read-only tmpfs covers `/etc/systemd/system.control`.

The second's record describes only the second, and nothing on the second depends on the head, so there
is no loop: second's state → head's initrd → head's PCR 9 → the buyer's record of the head.

With `/etc/sealed-enforce` in the initrd, sysinit *requires* the service and a failure force-reboots.
A missing, slow or refused second machine is **not** a failure: the head's service is up before it
looks for it, retries, and only reports. Engine crashes and memory kills do not reboot either.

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
- **A way back in (below), tried on both machines.**

## Bring-up, in order

`H` head, `S` second, `L` the laptop that keeps the records. **Enforce** means, on that machine:

```bash
sudo touch /etc/sealed-enforce && sudo update-initramfs -u && sudo update-grub && sudo reboot
```

1. **S:** `./install.sh second && sudo reboot` (not enforcing). `systemctl is-active sealed` must say
   `active`; if not, `journalctl -u sealed` and fix before going on.
2. **S:** enforce. Check `active` again.
3. **L:** `mkdir -p ref-second && cp ref/root.cer ref-second/`, put the second's own `leaf.cer` there, then
   `python3 verify.py --ref ref-second enroll S`.
4. **L → H:** copy this folder, with `ref-second/`.
5. **H:** `./install.sh head && sudo reboot` (not enforcing), and reboot S. Check `active` on both.
6. **L:** `python3 verify.py status H` until `serving` or `stopped`.
7. The first time it stops: the follower engine read files the record lacks. **Before rebooting S**, read
   the names, run the `enroll S` command of step 3 again (it adds to the record), then repeat 4 to 6.
   Expect two or three rounds. A stop always needs both machines rebooted.
8. **H:** once `serving`, enforce. Reboot S too. Wait for `serving`.
9. **L:** `rm -f ref/good-boot.json; python3 verify.py enroll H`.
10. **L:** `python3 verify.py run H "prompt" 300`. If it refuses files read while serving the first
    request, look at them, enroll again, rerun.

Records hold only for enforcing boots. After any rebuild of S's initrd (kernel or driver update, a new
`install.sh`): redo 1 to 9. `install.sh` always turns enforcement off, so start from the machine's step.
Records come from the owner's machines; a real buyer needs ones published independently.

## If it will not boot

DGX OS has GRUB timeout 0: there is **no boot menu** and no editing the kernel line at the keyboard. A
broken enforcing boot reboots in a loop and needs **network rescue** (firmware, Save & Exit, Boot
Override, PXE, from a machine serving a `grub.cfg` that boots the installed kernel with `sealed.off`)
or a USB rescue stick. Afterwards put the disk first again with `efibootmgr -o`. `sealed.off` changes the
boot record, so checks refuse. What can break a working enforcing boot: a package update that adds a
shortcut into a changing folder, or breaks Python, `cryptography` or the TPM tools. Stop automatic
updates, or remove `/etc/sealed-enforce` and rebuild the initrd before updating.

Stop enforcing: `sudo rm /etc/sealed-enforce && sudo update-initramfs -u && sudo reboot`. Remove: also
delete `/etc/initramfs-tools/hooks/sealed` and `/etc/initramfs-tools/scripts/init-bottom/sealed` first.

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
- `ref/leaf.cer` (the head's) and `ref-second/leaf.cer` (the second's): each TPM certificate names its maker's
  intermediate under "CA Issuers"; the two machines may differ. Copy `ref/root.cer` to `ref-second/`.
