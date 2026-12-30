set -e
cd "$(dirname "$0")"
sudo install -d -m 755 /usr/local/lib/sealed
[ -f shortcuts.txt ] || { echo "missing shortcuts.txt: see README (sudo ../list-shortcuts.py)" >&2; exit 1; }
bash build-guard.sh
sudo install -m 755 seal.sh guard /usr/local/lib/sealed/
sudo install -m 644 shortcuts.txt /usr/local/lib/sealed/
sed "s#@HOME@#$HOME#g" server.py | sudo install -m 644 /dev/stdin /usr/local/lib/sealed/server.py
sudo install -m 644 ima-policy /etc/ima/ima-policy
# The service starts from the initrd, not from the system disk.
sudo systemctl disable sealed.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/sealed.service
sudo mkdir -p /etc/systemd/system.control
sudo install -m 755 initrd-hook /etc/initramfs-tools/hooks/sealed
sudo install -m 755 initrd-start /etc/initramfs-tools/scripts/init-bottom/sealed
sudo update-initramfs -u 2>&1 | tail -1
sudo update-grub >/dev/null 2>&1
