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
# Restore the policy that was there, or remove the one install.sh created, but only while the policy in place is
# known to be the one it installed. Otherwise everything stays for you to sort out, however often this runs.
ours=$(cat /etc/ima/ima-policy.sealed-sha256 2>/dev/null || true)
now=$(sha256sum /etc/ima/ima-policy 2>/dev/null | cut -d' ' -f1 || true)
if [ -n "$ours" ] && [ "$now" = "$ours" ]; then
    if [ -e /etc/ima/ima-policy.before-sealed ] || [ -L /etc/ima/ima-policy.before-sealed ]; then
        sudo mv -T /etc/ima/ima-policy.before-sealed /etc/ima/ima-policy
    elif [ -e /etc/ima/ima-policy.created-by-sealed ]; then
        sudo rm -f /etc/ima/ima-policy
    else
        # An install from before these markers existed did not record whether a policy was there first.
        echo "/etc/ima/ima-policy is the sealed one, from an install that did not record what was there before: left in place, remove it by hand if it was not yours" >&2
    fi
    sudo rm -f /etc/ima/ima-policy.sealed-sha256 /etc/ima/ima-policy.created-by-sealed
elif [ -e /etc/ima/ima-policy.before-sealed ] || [ -L /etc/ima/ima-policy.before-sealed ] || [ -e /etc/ima/ima-policy.created-by-sealed ]; then
    echo "/etc/ima/ima-policy is not the one install.sh wrote: left as it is (any earlier one is ima-policy.before-sealed)" >&2
fi
# The kernel line from "Before you start" (program recording and the BPF security hooks) was added by hand, and may
# share its file with other settings: it is yours to remove.
if [ -e /etc/default/grub.d/zz-ima.cfg ]; then
    echo "/etc/default/grub.d/zz-ima.cfg is left as it is: remove the sealed kernel settings from it, then sudo update-grub" >&2
fi
echo "removed. Reboot to end this boot's locks."
