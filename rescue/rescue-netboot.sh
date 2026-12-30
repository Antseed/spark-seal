#!/bin/bash
# Run with sudo on a second machine, with an ethernet cable to the Spark that will not boot, then power-cycle it
# (firmware: network boot). It boots that Spark's own installed system with the sealed service switched off.
# Usage: sudo ./rescue-netboot.sh <root filesystem UUID of the broken Spark> <kernel version> [interface]
set -e
uuid=${1:?root UUID} kernel=${2:?kernel version} nic=${3:-enP7s7}
apt-get install -y -q dnsmasq-base grub-efi-arm64-signed shim-signed >/dev/null
r=/srv/rescue; mkdir -p $r/grub
cp /usr/lib/shim/shimaa64.efi.signed.latest $r/shimaa64.efi
cp /usr/lib/grub/arm64-efi-signed/grubnetaa64.efi.signed $r/grubaa64.efi
cat > $r/grub/grub.cfg <<G
set timeout=3
menuentry "Start with the sealed service switched off" {
    search --no-floppy --fs-uuid --set=root $uuid
    linux /boot/vmlinuz-$kernel root=UUID=$uuid ro init_on_alloc=0 iommu.passthrough=0 console=tty0 pci=pcie_bus_safe initcall_blacklist=tegra234_cbb_init,power_wrap_init kho=off sealed.off
    initrd /boot/initrd.img-$kernel
}
G
chmod -R a+rX $r
nmcli dev set $nic managed no 2>/dev/null || true
ip addr flush dev $nic; ip addr add 192.168.200.1/24 dev $nic; ip link set $nic up
exec dnsmasq --no-daemon --conf-file=/dev/null --port=0 --interface=$nic --bind-interfaces \
  --dhcp-range=192.168.200.10,192.168.200.50,255.255.255.0,1h --enable-tftp --tftp-root=$r \
  --dhcp-boot=shimaa64.efi,,192.168.200.1
