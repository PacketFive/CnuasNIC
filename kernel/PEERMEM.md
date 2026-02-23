# CnuasNIC peer memory: dma-buf backed memory regions

<!-- SPDX-License-Identifier: CC-BY-4.0 -->

This note describes the importer half of the Cnuas peer-memory path:
how `cnuas_ib.ko` registers a dma-buf as a memory region and how the
software data path reaches bytes that live in another device's PCI BAR.
The exporter half, the userspace API, and the security and lifetime
rules for the GPU side are documented in
`src/cnuasgpu/peermem/README.md`.

## Not the legacy peer-memory API

CnuasNIC does **not** implement or depend on
`ib_register_peer_memory_client()`, the out-of-tree interface that
`nvidia-peermem` uses. The pinned Cnuas kernel carries
`ib_device_ops.reg_user_mr_dmabuf` and `UVERBS_METHOD_REG_DMABUF_MR`, so
peer memory arrives through the standard verbs surface:

```
ibv_reg_dmabuf_mr()
  -> UVERBS_METHOD_REG_DMABUF_MR         (drivers/infiniband/core/uverbs_std_types_mr.c)
  -> ib_device_ops.reg_user_mr_dmabuf
  -> cnuas_reg_user_mr_dmabuf()          (kernel/cnuas_ib.c)
```

Registering `.reg_user_mr_dmabuf` in `cnuas_ib_ops` is the whole opt-in.
`ib_core` advertises `IB_USER_VERBS_CMD_REG_DMABUF_MR` on its own once
the op is present, and a consumer with a new enough rdma-core can call
`ibv_reg_dmabuf_mr()` against a CnuasGPU export with no Cnuas-specific
userspace verb.

This is also distinct from CnuasLink, which moves bytes GPU-to-GPU over
the Cnuas GPU interconnect and never touches the RDMA stack.

## Two backings, one interface

```c
enum cnuas_mr_kind { CNUAS_MR_UMEM, CNUAS_MR_DMABUF };

struct cnuas_mr {
	struct ib_mr ibmr;
	struct kref ref;
	struct rcu_head rcu;
	struct work_struct release_work;
	enum cnuas_mr_kind kind;

	struct ib_umem *umem;       /* CNUAS_MR_UMEM   */

	struct dma_buf *dmabuf;     /* CNUAS_MR_DMABUF */
	struct iosys_map map;       /* vmapped for the MR's lifetime */
	u64 dmabuf_offset;
	bool vmapped;
	bool cpu_access;

	u64 iova, length;
	u32 lkey, rkey;
	int access_flags;
};
```

Three functions are the only code allowed to look at `umem` or `map`:

```c
int cnuas_mr_read (const struct cnuas_mr *, u64 off, void *dst, size_t len);
int cnuas_mr_write(const struct cnuas_mr *, u64 off, const void *src, size_t len);
int cnuas_mr_atomic(const struct cnuas_mr *, u64 off, bool cmp_swap,
                    u64 compare, u64 swap_or_add, u64 *original);
```

They bounds-check once, in terms the caller cannot get wrong (an offset
into the MR and a length), and then dispatch:

| | `CNUAS_MR_UMEM` | `CNUAS_MR_DMABUF` |
|---|---|---|
| read | `sg_pcopy_to_buffer` over the umem scatterlist | `iosys_map_memcpy_from` (`memcpy_fromio`) |
| write | `sg_pcopy_from_buffer` | `iosys_map_memcpy_to` (`memcpy_toio`) |
| atomic | `cmpxchg` / `atomic64_fetch_add` on a `kmap_local_page()` | read-modify-write under `cnuas_peer_atomic_lock` |

The refactor exists because the previous code walked
`mr->umem->sgt_append.sgt.sgl` directly in roughly a dozen places. Every
one of those would have either NULL-dereferenced on a peer MR or, worse,
treated device MMIO as ordinary pinned RAM. `struct ib_umem *` fields in
`cnuas_recv_wqe`, `cnuas_read_inflight`, and `qp->rx_msg` are now
`struct cnuas_mr *`.

Converted call sites, all of which now work with either backing:

- send SGE assembly, hoisted into one `cnuas_copy_sge_slice()` shared by
  the RoCEv2 and native-IB frame builders and by the UD send path
- `cnuas_post_recv` and `cnuas_post_srq_recv`
- RDMA WRITE responder landing (FIRST / MIDDLE / LAST / ONLY, plus the
  `_IMM` variants that consume a receive WQE)
- SEND responder landing (FIRST / MIDDLE / LAST / ONLY)
- RDMA READ responder (`cnuas_send_read_resp`) and requester landing
  (`cnuas_rx_handle_read_resp`)
- atomic responder RMW and requester pre-image delivery
- UD receive, including the synthesized 40-byte GRH prefix

### Why vmap rather than a DMA mapping

CnuasNIC is a software RNIC. There is no hardware engine to feed a
scatter list to; the CPU moves every byte. So the importer does not use
`ib_umem_dmabuf_get_pinned()` and does not require the exporter to
produce a DMA address for the BAR. It calls `dma_buf_vmap_unlocked()`
once at registration and keeps the mapping for the MR's lifetime.

Holding it is not an optimisation. `dma_buf_vmap()` sleeps, and the
receive path runs in softirq, so re-establishing the mapping per packet
is not merely slow but impossible.

The exporter tags the mapping `is_iomem` via
`iosys_map_set_vaddr_iomem()`, which is what keeps this honest: the
`iosys_map_memcpy_*` helpers then emit `memcpy_toio`/`memcpy_fromio`
rather than a plain `memcpy`, and the compiler will not quietly turn BAR
traffic into ordinary loads and stores.

`dma_buf_begin_cpu_access()` is called for the whole registration, and
its answer is used as an access-control probe. For a BAR exporter this
is mostly bookkeeping, but a host-memory exporter needs it to know its
pages are being touched by the CPU rather than by a device, and skipping
it would make this driver correct only against Cnuas's own exporter.

A refusal in the writing direction is meaningful rather than benign:
dma-buf has no read-only vmap, so refusing
`begin_cpu_access(DMA_TO_DEVICE)` is the only way an exporter can
declare a read-only window to a CPU-access importer. The driver
therefore probes with `DMA_BIDIRECTIONAL`, falls back to
`DMA_FROM_DEVICE` on `-EPERM`/`-EACCES`, sets `mr->read_only`, and
rejects the registration outright if it asked for
`IB_ACCESS_LOCAL_WRITE`, `IB_ACCESS_REMOTE_WRITE`, or
`IB_ACCESS_REMOTE_ATOMIC`. `cnuas_mr_write()` and `cnuas_mr_atomic()`
refuse a read-only MR as a second line of defence. An exporter that
implements neither callback accepts both directions and is
unconstrained, which is the right default.

### Atomics on peer memory

Device MMIO has no CPU atomic: an 8-byte BAR read-modify-write is three
separate bus transactions. Peer MRs therefore serialise atomics
driver-wide under `cnuas_peer_atomic_lock`. That makes concurrent RDMA
atomics against the same peer region correct with respect to each other,
which is what IBA C9-104 requires of the responder. It does not - and at
this layer cannot - serialise against the peer device mutating the same
location on its own. Host MRs are unaffected and still get a genuine CPU
atomic.

## MR lifetime

Posted receive WQEs and in-flight RDMA READ / atomic slots outlive the
verb that named them, so `struct cnuas_mr` is refcounted.

- `ib_dereg_mr()` erases the key from `dev->mr_xa` and drops the
  consumer's reference. It does not free the backing.
- Every armed receive slot, every in-flight READ/atomic slot, and an
  in-progress inbound message (`qp->rx_msg`) each hold one reference.
- Lookups resolve a wire key with `kref_get_unless_zero()` under
  `rcu_read_lock()`, and the struct is freed with `kfree_rcu()`. A
  lookup racing a deregistration either wins and holds a real reference
  or reports the key as unknown; it never sees freed memory.
- The final put frequently lands in the RX softirq while the teardown
  (`ib_umem_release`, `dma_buf_vunmap_unlocked`, `dma_buf_put`) sleeps,
  so `cnuas_mr_kref_release()` bounces it onto `system_unbound_wq`.

Reference ownership across the receive ring is explicit because it is
the easy thing to get wrong:

- The ring holds one reference per armed slot.
- `cnuas_qp_recv_commit()` clears the ring's pointer and transfers the
  reference to the caller's copy, which must either put it or pass it to
  `qp->rx_msg`.
- `cnuas_qp_recv_bail()` leaves the reference with the ring, and the
  caller's copy of the slot becomes stale.
- `cnuas_rx_msg_reset()` is the single exit from the multi-packet
  assembly window - completion, NAK, out-of-sequence, or QP teardown -
  so the landing MR cannot leak.
- `cnuas_destroy_qp()` and `cnuas_destroy_srq()` sweep any references
  still held by armed slots.

## Access flags

The host MR path previously discarded `access` after handing it to
`ib_umem_get()`. It is now recorded per MR and checked consistently, for
both backings:

| Operation | Required |
|---|---|
| posted receive / SRQ receive target | `IB_ACCESS_LOCAL_WRITE` |
| RDMA READ requester landing buffer | `IB_ACCESS_LOCAL_WRITE` |
| atomic requester pre-image buffer | `IB_ACCESS_LOCAL_WRITE` |
| RDMA WRITE responder target | `IB_ACCESS_REMOTE_WRITE` |
| RDMA READ responder source | `IB_ACCESS_REMOTE_READ` |
| RC atomic responder target | `IB_ACCESS_REMOTE_ATOMIC` |
| send SGE source | none (a local read is always permitted) |

Local violations fail the verb with `-EACCES`; remote violations are
NAK'd with the rkey-violation syndrome rather than silently honoured.

## Registration and teardown

`cnuas_reg_user_mr_dmabuf()` matches the pinned kernel's signature
exactly:

```c
struct ib_mr *(*reg_user_mr_dmabuf)(struct ib_pd *pd, u64 offset,
                                    u64 length, u64 virt_addr, int fd,
                                    int mr_access_flags,
                                    struct ib_dmah *dmah,
                                    struct uverbs_attr_bundle *attrs);
```

It validates and then acquires, in an order chosen so every failure has
exactly one unwind path:

1. reject `dmah` (no DMA handle support), zero length, and any
   `offset + length` or `virt_addr + length` that overflows
2. re-check that `offset` and `virt_addr` agree on their page offset -
   the uverbs core checks this too, but the arithmetic below is ours
3. `dma_buf_get(fd)` - a descriptor that is not a dma-buf comes back as
   `-EINVAL` here
4. reject `offset + length > dmabuf->size`
5. `dma_buf_vmap_unlocked()`, then `dma_buf_begin_cpu_access()`
6. `xa_alloc()` a stable non-zero key used as both lkey and rkey

`cnuas_dereg_mr()` unpublishes the key and drops one reference.
`cnuas_mr_backing_teardown()` - reached from the work item once the last
reference goes - runs `dma_buf_end_cpu_access()`,
`dma_buf_vunmap_unlocked()`, and `dma_buf_put()` in that order, each
guarded by the flag recorded at registration so a partially-set-up MR
unwinds correctly.

`MODULE_IMPORT_NS("DMA_BUF")` is required: the dma-buf symbols are
exported into that namespace.

## Building and testing

```sh
# Against a prepared kernel tree (6.19 or the pinned Cnuas tree).
make -C kernel KDIR=/path/to/linux

# Against the running kernel, if it is new enough.
make -C kernel
```

The kernel side needs a loaded module to exercise, so the automated
coverage lives with the exporter, where the ABI and the userspace
contract can be tested on any build host:

```sh
make -C ../cnuasgpu/peermem check          # host: ABI, validators, ownership
make -C ../cnuasgpu/peermem check-device   # guest: lifetime + end-to-end RDMA
```

`cnuas-peermem-smoke` is the end-to-end gate for this driver. It
allocates CnuasGPU memory, seeds it, exports it, closes the GPU
descriptor, registers the dma-buf with a CnuasNIC PD, posts an RC
loopback send whose SGE names the peer MR, receives into a host MR, and
byte-compares the result. It skips (exit 77) when the GPU node, the RDMA
device, `ibv_reg_dmabuf_mr()`, or provider support is missing, so it is
safe to run unconditionally in CI.
