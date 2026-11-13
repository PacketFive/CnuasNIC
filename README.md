# CnuasNIC - Cnuas RoCE-IB Virtual NIC

CnuasNIC is the **guest-side** software stack for the Cnuas virtual RoCE-IB-vNIC
PCIe device (`cnuas-vnic`). It provides:

1. **`cnuas_net.ko`** - netdev driver (the L2 face of the device)
2. **`cnuas_ib.ko`** - InfiniBand `ib_device` driver (the L3/RDMA face)
3. **`cnuas` rdma-core provider** - userspace driver (so `libibverbs` and any
   verbs application sees the device)

A guest VM with the `cnuas-vnic` PCIe device + these drivers can talk RoCEv2
and InfiniBand to:

- The [CnuasSwitch](https://github.com/PacketFive/CnuasSwitch) virtual top-of-rack
  switch (the orchestration scenario)
- Any other endpoint with `cnuas-vnic` over a shared UNIX-socket fabric
- Eventually, upstream Linux RDMA stack consumers once the driver is upstreamed

See `cnuas-abi.h` for the kernel-userspace ABI shared with rdma-core.

## Components

| Path | Description |
|---|---|
| `kernel/` | Linux kernel modules (`cnuas_net.ko`, `cnuas_ib.ko`) |
| `kernel/PEERMEM.md` | dma-buf peer-memory design: how `reg_user_mr_dmabuf` lets an MR name another device's BAR |
| `rdma-core/` | rdma-core provider (drop-in for the upstream `rdma-core` source tree) |
| `userspace/` | Standalone `libcnuas.so` (verbs provider built without the rdma-core tree) |
| `vfio-user/` | `cnuasnic-vfu`: the device as a standalone vfio-user server for unmodified QEMU (see `vfio-user/README.md`) |
| `third_party/libvfio-user` | Submodule: [nutanix/libvfio-user](https://github.com/nutanix/libvfio-user), used by `vfio-user/` |
| `qemu/` | Submodule: [PacketFive/qemu](https://github.com/PacketFive/qemu) - host-side virtual NIC device |
| `LICENSE` | Dual GPL-2.0-or-later **OR** MIT (kernel modules are GPL-only) |

## Quick build

```sh
git clone --recurse-submodules git@github.com:PacketFive/CnuasNIC.git
cd CnuasNIC

# Kernel modules (against your host kernel)
make -C kernel KDIR=/lib/modules/$(uname -r)/build

# Standalone userspace provider (libcnuas.so)
make -C userspace

# vfio-user device server (cnuasnic-vfu)
make -C vfio-user

# rdma-core provider:
# Copy rdma-core/ contents into the upstream rdma-core source tree under
# providers/cnuas/, then rebuild rdma-core.
```

## Run

In a guest VM with `cnuas-vnic` PCIe device attached:

```sh
sudo insmod kernel/cnuas_net.ko
sudo insmod kernel/cnuas_ib.ko
ibv_devices       # should list cnuas_0
ibv_devinfo
```

## Versioning

CnuasNIC follows semver. The `qemu/` submodule is pinned to a tag in
`PacketFive/qemu` of the form `cnuas-qemu-vX.Y.Z` matching the device
interface version.

## License

Dual-licensed under GPL-2.0-or-later **OR** MIT. Kernel modules are
GPL-2.0-or-later only. See `LICENSE`.

## Project context

CnuasNIC is one of four independent components used by the
[Cnuas Virtual Datacenter (vdc)](https://github.com/PacketFive/vdc):

- **[CnuasGPU](https://github.com/PacketFive/CnuasGPU)** - virtual GPU
- **[CnuasLink](https://github.com/PacketFive/CnuasLink)** - GPU interconnect
- **[CnuasSwitch](https://github.com/PacketFive/CnuasSwitch)** - virtual
  Ethernet / InfiniBand switch
- **[CnuasNIC](https://github.com/PacketFive/CnuasNIC)** - RoCE-IB virtual NIC
  (this repo)
