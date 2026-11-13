# CnuasNIC vfio-user server

`cnuasnic-vfu` emulates the CnuasNIC PCIe device as a standalone
[vfio-user](https://github.com/nutanix/libvfio-user) server. QEMU attaches
it with the `vfio-user-pci` device, so no QEMU changes are needed.

The device model in the [PacketFive QEMU fork](https://github.com/PacketFive/qemu)
(`cnuas-vnic`) remains available as the reference implementation. Both expose
the same register interface and work with the same guest drivers.

## Device

| Property | Value |
|---|---|
| Vendor:device | `1b36:0017` |
| Subsystem | `1af4:1100` |
| Class | `0x0280` (network controller, other) |
| Link | PCIe Gen5 x16 (reported only) |
| BAR0 | 4 KiB register block |
| Interrupts | INTx (pin A) and one MSI vector |
| Maximum frame | 9216 bytes |

Frames travel over a `SOCK_SEQPACKET` UNIX socket to a
[CnuasSwitch](https://github.com/PacketFive/CnuasSwitch) port, one frame per
message.

## Build

Requirements: a C compiler, `make`, `meson`, `ninja`, `pkg-config`, and the
json-c and cmocka development packages (cmocka is only needed to configure
libvfio-user).

```sh
git submodule update --init third_party/libvfio-user
make -C vfio-user
```

This builds libvfio-user from the submodule as a static library. To link an
installed copy instead:

```sh
make -C vfio-user LIBVFIO_USER_CFLAGS=-I/usr/local/include/vfio-user \
     LIBVFIO_USER_LIBS="-L/usr/local/lib64 -lvfio-user"
```

## Run

Start the switch, then one server per guest NIC:

```sh
cnuas-vswitchd --run-dir /run/cnuas --personality roce --foreground &
vfio-user/cnuasnic-vfu --switch /run/cnuas/port_0.sock /run/cnuas/nic0.sock &
```

Options:

| Option | Meaning |
|---|---|
| `-s`, `--switch PATH` | Switch port socket. Retried every second until it is available. |
| `-m`, `--mac ADDR` | MAC address. Default: random, locally administered. |
| `-v`, `--verbose` | Log debug messages. |

Start QEMU 10.1 or later with shareable guest memory, so the server can map
guest RAM for DMA:

```sh
qemu-system-x86_64 -machine q35,memory-backend=mem \
    -object memory-backend-memfd,id=mem,size=4G,share=on -m 4G \
    -device pcie-root-port,id=rp0,chassis=1 \
    -device '{"driver": "vfio-user-pci", "bus": "rp0",
              "socket": {"path": "/run/cnuas/nic0.sock", "type": "unix"}}' \
    ...
```

The server serves one client at a time and waits for the next one when QEMU
exits.

## Guest drivers

Until the kernel drivers carry the `1b36:0017` ID, bind them by hand:

```sh
sudo modprobe cnuas_net
echo 1b36 0017 | sudo tee /sys/bus/pci/drivers/cnuas_net/new_id
sudo modprobe cnuas_ib
```

The driver must include the posted-write flush in `cnuas_xmit()`. QEMU posts
MMIO writes to vfio-user servers, as real hardware does, and older drivers
corrupt back-to-back transmits.

## Test

```sh
make -C vfio-user check QEMU=/path/to/qemu-system-x86_64
```

The test runs QEMU under the qtest accelerator against a stand-in switch
socket. No guest image or KVM is required.

## Limitations

- One receive slot. Further frames wait in the switch socket until the
  driver releases the slot.
- No live migration. QEMU blocks migration of vfio-user devices without
  migration support. The server is not told when the VM is paused, so
  received frames can still be written into a stopped guest, as with assigned
  hardware.

## License

`cnuasnic-vfu.c`, the Makefile and the test are GPL-2.0-or-later OR MIT.
libvfio-user is BSD-3-Clause.
