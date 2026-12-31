#!/bin/bash
# Removes what install.sh put on this machine; reboot afterwards. Safe to run again. /opt/sealed-tp2, the models
# and the packages stay. It stops at the first failure, with enforcement already off.
set -e
# First the initrd, for every kernel: only then does no boot depend on the service.
sudo rm -f /etc/sealed-enforce /etc/initramfs-tools/hooks/sealed /etc/initramfs-tools/scripts/init-bottom/sealed
sudo update-initramfs -u -k all
sudo rm -rf /usr/local/lib/sealed
sudo rm -f /etc/ld.so.conf.d/sealed-tp2.conf
sudo ldconfig
# Restore the policy that was there, or remove the one install.sh created. With neither on record (a second run,
# say) the policy in place is not known to be ours, so it stays.
if [ -e /etc/ima/ima-policy.before-sealed ]; then
    sudo mv /etc/ima/ima-policy.before-sealed /etc/ima/ima-policy
elif [ -e /etc/ima/ima-policy.created-by-sealed ]; then
    sudo rm -f /etc/ima/ima-policy /etc/ima/ima-policy.created-by-sealed
fi
# The kernel line added under "Before you start" (program recording and the BPF security hooks).
sudo rm -f /etc/default/grub.d/zz-ima.cfg
sudo update-grub
echo "removed. Reboot to end this boot's locks."
