#!/bin/bash
# install.sh head|second. Always leaves a NON-enforcing boot; README.md says when to enforce.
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
[ -f shortcuts.txt ] || { echo "missing shortcuts.txt: see README (sudo ../list-shortcuts.py)" >&2; exit 1; }
bash build-guard.sh
lib=/usr/local/lib/sealed
sudo rm -f /etc/sealed-enforce    # new code gets one boot that cannot loop
sudo rm -rf $lib
sudo install -d -o root -g root -m 755 $lib
sudo install -o root -g root -m 755 seal.sh guard $lib/
sudo install -o root -g root -m 644 server.py verify.py shortcuts.txt ima-policy $lib/
sed "s#@HOME@#$HOME#g" engine-$role.json | sudo install -o root -g root -m 644 /dev/stdin $lib/engine.json
if [[ $role == head ]]; then
    sudo install -o root -g root -m 644 ref-second/{good-boot.json,leaf.cer,root.cer} 
    sed "s#@HOME@#$HOME#g" engine-second.json | sudo install -o root -g root -m 644 /dev/stdin $lib/engine-second.json
fi
echo /opt/sealed-tp2/lib | sudo tee /etc/ld.so.conf.d/sealed-tp2.conf >/dev/null
sudo ldconfig
sudo chown -R root:root /opt/sealed-tp2
sudo chmod -R go-w /opt/sealed-tp2
sudo install -d -m 755 /etc/ima
sudo install -m 644 ima-policy /etc/ima/ima-policy
# The service starts from the initrd, not from the system disk.
sudo systemctl disable sealed.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/sealed.service
sudo mkdir -p /etc/systemd/system.control
sudo install -m 755 initrd-hook /etc/initramfs-tools/hooks/sealed
sudo install -m 755 initrd-start /etc/initramfs-tools/scripts/init-bottom/sealed
sudo update-initramfs -u 2>&1 | tail -1
sudo update-grub >/dev/null 2>&1
