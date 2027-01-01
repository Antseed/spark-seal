#!/bin/bash
# install.sh head|second. Always leaves a NON-enforcing boot; README.md says when to enforce. Undo: uninstall.sh.
set -e
role=$1
[[ $role == head || $role == second ]] || { echo "usage: install.sh head|second" >&2; exit 2; }
cd "$(dirname "$0")"
for f in /opt/sealed-tp2/bin/tensorfold-dsv41 /opt/sealed-tp2/bin/tf-dsv41 /opt/sealed-tp2/share/tp_mailbox.fatbin; do
    [ -e "$f" ] || { echo "missing $f" >&2; exit 1; }
done
if [[ $role == head && ! -f ref-second/good-boot.json ]]; then
    echo "missing ref-second/: enroll the second machine first (README.md)" >&2
    exit 1
fi
[ -s ref/leaf.cer ] || { echo "missing ref/leaf.cer: this machine's TPM intermediate certificate (README.md)" >&2; exit 1; }
[ -f shortcuts.txt ] || { echo "missing shortcuts.txt: see README (sudo ../list-shortcuts.py)" >&2; exit 1; }
if [[ $role == head ]]; then
    # The maker's root, and a record of the second machine that names its TPM chip: checked before anything changes.
    [ -s ref/root.cer ] || { echo "missing ref/root.cer: the TPM maker's root certificate (README.md)" >&2; exit 1; }
    # The head gets ref/root.cer, so the check below must not pass on another one beside the record.
    [ ! -e ref-second/root.cer ] || cmp -s ref-second/root.cer ref/root.cer \
        || { echo "ref-second/root.cer differs from ref/root.cer, the only root the head gets: remove it" >&2; exit 1; }
    python3 -B -c 'import sys; sys.path.insert(0, "."); import verify; sys.exit(0 if verify.load_refs("ref-second")["good"] else 1)' \
        || { echo "ref-second/good-boot.json is not a record of the second machine: enroll it again (README.md)" >&2; exit 1; }
fi
bash build-guard.sh
lib=/usr/local/lib/sealed
sudo rm -f /etc/sealed-enforce    # new code gets one boot that cannot loop
sudo rm -rf $lib
sudo install -d -o root -g root -m 755 $lib
sudo install -o root -g root -m 755 seal.sh guard $lib/
sudo install -o root -g root -m 644 server.py verify.py e2e.py shortcuts.txt ima-policy $lib/
sudo install -o root -g root -m 644 ref/leaf.cer $lib/own-leaf.cer
sed "s#@HOME@#$HOME#g" engine-$role.json | sudo install -o root -g root -m 644 /dev/stdin $lib/engine.json
if [[ $role == head ]]; then
    sudo install -o root -g root -m 644 ref-second/good-boot.json ref/root.cer $lib/
    sed "s#@HOME@#$HOME#g" engine-second.json | sudo install -o root -g root -m 644 /dev/stdin $lib/engine-second.json
fi
echo /opt/sealed-tp2/lib | sudo tee /etc/ld.so.conf.d/sealed-tp2.conf >/dev/null
sudo ldconfig
sudo chown -R root:root /opt/sealed-tp2
sudo chmod -R go-w /opt/sealed-tp2
sudo install -d -m 755 /etc/ima
# Keep a policy that was there before, for uninstall.sh.
# Kept as it is, not as what it points to: a policy that is a link is put back as that link.
if [ -f /etc/ima/ima-policy ] && [ ! -e /etc/ima/ima-policy.before-sealed ] && [ ! -L /etc/ima/ima-policy.before-sealed ] \
        && ! cmp -s ima-policy /etc/ima/ima-policy; then
    sudo cp -pP /etc/ima/ima-policy /etc/ima/ima-policy.before-sealed
    # install(1) below would write through a link into the file it points to.
    [ ! -L /etc/ima/ima-policy ] || sudo rm -f /etc/ima/ima-policy
fi
# No policy before this one: uninstall.sh may remove it. Anything else it leaves alone.
[ -e /etc/ima/ima-policy ] || sudo touch /etc/ima/ima-policy.created-by-sealed
sudo install -m 644 ima-policy /etc/ima/ima-policy
# What was installed: uninstall.sh changes only a policy that is still this one.
sha256sum ima-policy | cut -d' ' -f1 | sudo tee /etc/ima/ima-policy.sealed-sha256 >/dev/null
# The service starts from the initrd, not from the system disk.
sudo systemctl disable sealed.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/sealed.service
sudo mkdir -p /etc/systemd/system.control
sudo install -m 755 initrd-hook /etc/initramfs-tools/hooks/sealed
sudo install -m 755 initrd-start /etc/initramfs-tools/scripts/init-bottom/sealed
sudo update-initramfs -u 2>&1 | tail -1
sudo update-grub >/dev/null 2>&1
