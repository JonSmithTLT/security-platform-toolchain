#!/usr/bin/env bash
# Starts the workplace as a virtual machine. It gets the address of this container in the company's network.
set -euo pipefail
address=$(ip -4 -o address show eth0 | sed 's/.*inet //; s/ .*//')

cat > /system/etc/rc.d/rc.local <<END
#!/bin/bash
# The company's network, and the door for SSH. The cards can come late, and in any order.
for _ in {1..60}; do
    [[ \$(grep -l 52:54:00:07 /sys/class/net/*/address | wc -l) == 2 ]] && break
    sleep 1
done
for card in /sys/class/net/*; do
    name=\$(basename "\$card")
    case \$(cat "\$card/address") in
        52:54:00:07:00:01) ip address add $address dev "\$name" ;;
        52:54:00:07:00:02) ip address add 10.0.2.15/24 dev "\$name" ;;
        *) continue ;;
    esac
    ip link set "\$name" up
done
ip -4 -o address > /dev/console
END
chmod +x /system/etc/rc.d/rc.local
echo pier > /system/etc/hostname
# The labels that SELinux needs. An image has none.
chroot /system setfiles -F /etc/selinux/targeted/contexts/files/file_contexts / > /dev/null
truncate -s 90G /vm/system.img
mkfs.ext4 -q -F -d /system /vm/system.img
size=$(du -sLm /media | cut -f1)
truncate -s "$((size + size / 10 + 200))M" /vm/media.img
mkfs.ext4 -q -F -d /media /vm/media.img

ip address flush dev eth0
ip link add office type bridge
ip tuntap add buoy mode tap
for port in eth0 buoy; do ip link set "$port" master office; done
for port in eth0 buoy office; do ip link set "$port" up; done

speed=(-accel kvm -cpu host)
# Without KVM it works too, but takes many times as long.
[[ -w /dev/kvm ]] || speed=(-accel "tcg,thread=multi" -cpu max)
exec /usr/libexec/qemu-kvm "${speed[@]}" -machine q35 -smp "$(nproc)" -m "${MEMORY:-10G}" -display none -monitor none -serial stdio \
    -kernel /system/boot/kernel -initrd /system/boot/first -append "root=/dev/vda rw console=ttyS0 net.ifnames=0 enforcing=1" \
    -drive file=/vm/system.img,if=virtio,format=raw,discard=unmap -drive file=/vm/media.img,if=virtio,format=raw,readonly=on \
    -netdev tap,id=office,ifname=buoy,script=no,downscript=no -device virtio-net-pci,netdev=office,mac=52:54:00:07:00:01 \
    -netdev "user,id=door,restrict=on,hostfwd=tcp:127.0.0.1:22-:22" -device virtio-net-pci,netdev=door,mac=52:54:00:07:00:02
