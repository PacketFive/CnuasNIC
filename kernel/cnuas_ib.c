#include <linux/module.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <linux/if_ether.h>
#include <linux/etherdevice.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/notifier.h>
#include <linux/scatterlist.h>
#include <linux/crc32.h>
#include <linux/unaligned.h>
#include <net/ip.h>
#include <rdma/ib_verbs.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_umem.h>
#include <rdma/ib_mad.h>
#include <rdma/ib_smi.h>
#include <rdma/ib_addr.h>

#include "cnuas_ib.h"
#include "cnuas_proto.h"

static struct cnuas_dev *cnuas_dev_instance;

/* Forward declarations needed by callers earlier in the file. */
static void cnuas_mcast_sweep_qp(struct cnuas_qp *qp);

/* RCU-friendly accessor used by the RX notifier path. */
static inline struct cnuas_dev *cnuas_dev_get(void)
{
	return READ_ONCE(cnuas_dev_instance);
}

/* ---- RoCEv2 ICRC (cnuasnic-icrc) -------------------------------------
 *
 * IBA C5.2.5 / Annex A17.4.4 define ICRC as a CRC32 over the
 * invariant header section.  For RoCEv2 over IPv4 that's:
 *
 *   pseudo-LRH (8 bytes of 0xff, replacing the IB LRH that doesn't
 *               exist in RoCEv2; we fold this into the CRC seed)
 *   IPv4 header  (with TTL, TOS, hdr-checksum all set to 0xff)
 *   UDP header   (with UDP-checksum set to 0xff)
 *   BTH          (with the resv8a byte set to 0xff)
 *   ext-headers + payload (as-is)
 *
 * The starting CRC value 0xdebb20e3 is the well-known result of
 * computing crc32_le over 8 bytes of 0xff starting from
 * 0xffffffff (the canonical CRC32 seed).  rxe and mlx5 both use
 * this exact constant; it's referenced in the IBA spec.
 *
 * On TX we compute the ICRC after building the rest of the frame
 * (so the buffer already has the right BTH/RETH/AETH/payload),
 * mask the variant fields in a SCRATCH copy of the headers, run
 * the CRC, and write the result into the trailing 4-byte ICRC
 * slot.  The masked copy is necessary because TTL/TOS/checksum
 * legitimately change in transit; if we masked them in the wire
 * skb itself the peer (or any L3 hop) would see broken IPv4.
 *
 * On RX we replay the same compute over the received frame and
 * compare against the trailing 4 bytes.  Phase H5b ships
 * compute-on-TX + validate-on-RX with drop-on-mismatch, but
 * still accepts icrc == 0 as a legacy-compat path (older frames
 * built before this commit have ICRC stubbed to zero).
 */

#define CNUAS_ICRC_SEED	0xdebb20e3

static __le32 cnuas_compute_icrc(const struct sk_buff *skb,
				  size_t l3_offset, size_t l3_len,
				  size_t l4_offset, size_t l4_len,
				  size_t bth_offset, size_t payload_len)
{
	u8 hdr_copy[sizeof(struct iphdr) + sizeof(struct udphdr) +
		    CNUAS_BTH_LEN];
	struct iphdr *iph_c;
	struct udphdr *udph_c;
	struct cnuas_bth *bth_c;
	u32 crc = CNUAS_ICRC_SEED;
	size_t hdr_len;

	if (l3_len != sizeof(struct iphdr) ||
	    l4_len != sizeof(struct udphdr))
		return 0;       /* shouldn't happen; defensive */

	hdr_len = l3_len + l4_len + CNUAS_BTH_LEN;
	if (hdr_len > sizeof(hdr_copy))
		return 0;

	memcpy(hdr_copy, skb->data + l3_offset, l3_len);
	memcpy(hdr_copy + l3_len, skb->data + l4_offset, l4_len);
	memcpy(hdr_copy + l3_len + l4_len, skb->data + bth_offset,
	       CNUAS_BTH_LEN);

	iph_c = (struct iphdr *)hdr_copy;
	udph_c = (struct udphdr *)(hdr_copy + l3_len);
	bth_c = (struct cnuas_bth *)(hdr_copy + l3_len + l4_len);

	/* Invariant-mask the IPv4 variant bytes. */
	iph_c->ttl = 0xff;
	iph_c->tos = 0xff;
	iph_c->check = 0xffff;

	/* UDP checksum: variant on transit. */
	udph_c->check = 0xffff;

	/* BTH resv8a: the high 8 bits of the be32 qpn word per IBA
	 * BTH layout.  rxe ORs in ~BTH_QPN_MASK; we do the same.
	 */
	bth_c->qpn |= cpu_to_be32(0xff000000);

	crc = crc32_le(crc, hdr_copy, hdr_len);

	/* Continue the CRC over the rest of the frame: anything
	 * between BTH and the trailing ICRC field.  That includes
	 * RETH / AETH / AtomicETH / payload, all already in their
	 * final form (no masking needed for those).
	 */
	if (payload_len)
		crc = crc32_le(crc, skb->data + bth_offset + CNUAS_BTH_LEN,
			       payload_len);

	/* Final XOR with 0xffffffff per CRC32 convention; rxe does
	 * `crc = ~crc;` immediately before writing.
	 */
	return cpu_to_le32(~crc);
}

/*
 * Finalise the ICRC for a fully-assembled TX skb.  The skb must
 * already have its trailing 4-byte ICRC slot allocated via
 * skb_put; we compute the CRC over the masked headers + payload
 * and stamp the result into that slot.
 *
 * Layout assumed: [eth ETH_HLEN][ip4 sizeof(iphdr)][udp sizeof(udphdr)]
 *                 [bth CNUAS_BTH_LEN][... ext headers + payload ...]
 *                 [icrc CNUAS_ICRC_LEN].
 */
static void cnuas_finalize_icrc(struct sk_buff *skb)
{
	size_t l3_off = ETH_HLEN;
	size_t l4_off = l3_off + sizeof(struct iphdr);
	size_t bth_off = l4_off + sizeof(struct udphdr);
	size_t icrc_off;
	size_t payload_len;
	__le32 icrc;

	if (skb->len < l3_off + sizeof(struct iphdr) +
		       sizeof(struct udphdr) + CNUAS_BTH_LEN +
		       CNUAS_ICRC_LEN)
		return;

	icrc_off = skb->len - CNUAS_ICRC_LEN;
	payload_len = icrc_off - bth_off - CNUAS_BTH_LEN;

	icrc = cnuas_compute_icrc(skb, l3_off, sizeof(struct iphdr),
				   l4_off, sizeof(struct udphdr),
				   bth_off, payload_len);
	memcpy(skb->data + icrc_off, &icrc, CNUAS_ICRC_LEN);
}

/*
 * Validate the ICRC on a received frame.  Returns true if the
 * trailing 4 bytes match what we'd compute over the masked
 * headers + payload, OR if the trailing 4 bytes are all zero
 * (legacy compat: frames produced before this commit have icrc
 * stubbed to zero and should still be accepted).
 */
static bool cnuas_validate_icrc(const struct sk_buff *skb,
				 size_t l3_off, size_t l4_off,
				 size_t bth_off, size_t icrc_off,
				 size_t payload_len)
{
	__le32 got_le;
	__le32 want_le;
	u32 got;

	memcpy(&got_le, skb->data + icrc_off, CNUAS_ICRC_LEN);
	got = le32_to_cpu(got_le);
	if (got == 0)
		return true;    /* legacy-compat: accept icrc==0 */

	want_le = cnuas_compute_icrc(skb, l3_off, sizeof(struct iphdr),
				      l4_off, sizeof(struct udphdr),
				      bth_off, payload_len);
	return got_le == want_le;
}

/* Forward declarations: kept up here so any function below can
 * reach the H3 reliability helpers and the late-defined helpers
 * without ordering tricks.
 */
static u8 cnuas_opcode_for_send_wr(const struct ib_send_wr *wr,
				    enum ib_qp_type qp_type);
static void cnuas_qp_retransmit_timer_fn(struct timer_list *t);
static void cnuas_qp_flush_unacked(struct cnuas_qp *qp,
				    enum ib_wc_status status);
static unsigned long cnuas_timeout_to_jiffies(u8 timeout);
static int cnuas_send_ack(struct cnuas_qp *qp, u32 ack_psn, u8 syndrome);
static int cnuas_register_read_inflight(struct cnuas_qp *qp,
					 const struct ib_send_wr *wr,
					 u32 psn);
static int cnuas_register_atomic_inflight(struct cnuas_qp *qp,
					   const struct ib_send_wr *wr,
					   u32 psn, u8 kind);
static int cnuas_send_read_resp(struct cnuas_qp *qp,
				 u8 opcode, u32 resp_psn,
				 const struct cnuas_mr *mr, u64 mr_offset,
				 size_t chunk_len);
static int cnuas_send_atomic_ack(struct cnuas_qp *qp, u32 req_psn,
				  u64 original_value);
static void cnuas_rx_handle_read_req(struct cnuas_qp *qp,
				      const struct cnuas_bth *bth,
				      const u8 *payload, size_t payload_len);
static void cnuas_rx_handle_read_resp(struct cnuas_qp *qp,
				       u8 opcode,
				       u32 resp_psn,
				       const u8 *payload, size_t payload_len);
static void cnuas_rx_handle_atomic_req(struct cnuas_qp *qp,
					const struct cnuas_bth *bth,
					const u8 *payload, size_t payload_len);
static void cnuas_rx_handle_atomic_ack(struct cnuas_qp *qp,
					u32 ack_psn,
					const u8 *payload, size_t payload_len);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("PacketFive / Project Cnuas");
MODULE_DESCRIPTION("Cnuas RoCE-IB-vNIC RDMA driver");
MODULE_VERSION(CNUAS_IB_DRV_VERSION);
MODULE_IMPORT_NS("DMA_BUF");

/* ---- MR backing (cnuasnic-peermem) ------------------------------------
 *
 * Every byte this driver moves in or out of consumer memory goes
 * through cnuas_mr_read() / cnuas_mr_write() / cnuas_mr_atomic().
 * That is not tidiness for its own sake: an MR is either an ordinary
 * ib_umem over pinned host pages or a dma-buf import whose bytes are
 * a peer device's PCI BAR, and the two need different instructions.
 * Host pages take sg_pcopy_*; BAR MMIO takes memcpy_toio/fromio via
 * the iosys_map the exporter tagged is_iomem.  A direct
 * mr->umem->sgt_append walk anywhere outside these helpers would
 * either NULL-deref on a peer MR or, worse, treat device MMIO as
 * ordinary RAM.
 *
 * Bounds are checked here too, once, in terms the caller cannot get
 * wrong: an offset into the MR and a length.
 */

/*
 * Serialises RC atomics against dma-buf-backed peer memory.
 *
 * Host-page MRs get true CPU atomics (cmpxchg / atomic64_fetch_add)
 * on the kernel mapping.  Device MMIO has no such primitive from the
 * CPU side -- an 8-byte BAR read-modify-write is three separate
 * transactions -- so peer MRs are serialised driver-wide instead.
 * That makes concurrent RDMA atomics against the same peer region
 * correct with respect to each other, which is what IBA C9-104 needs
 * from the responder; it does not and cannot serialise against the
 * peer device mutating the same location on its own.
 */
static DEFINE_SPINLOCK(cnuas_peer_atomic_lock);

/*
 * Workqueue for deferred MR teardown.
 *
 * Private rather than system_unbound_wq so module exit can flush it:
 * the work item runs this module's code, and a pending item at
 * module_exit time would be a call into freed text.
 */
static struct workqueue_struct *cnuas_mr_wq;

static void cnuas_mr_backing_teardown(struct cnuas_mr *mr)
{
	switch (mr->kind) {
	case CNUAS_MR_UMEM:
		if (mr->umem)
			ib_umem_release(mr->umem);
		mr->umem = NULL;
		break;
	case CNUAS_MR_DMABUF:
		if (!mr->dmabuf)
			break;
		if (mr->cpu_access) {
			dma_buf_end_cpu_access(mr->dmabuf, mr->cpu_dir);
			mr->cpu_access = false;
		}
		if (mr->vmapped) {
			dma_buf_vunmap_unlocked(mr->dmabuf, &mr->map);
			mr->vmapped = false;
		}
		dma_buf_put(mr->dmabuf);
		mr->dmabuf = NULL;
		break;
	}
}

static void cnuas_mr_release_work(struct work_struct *work)
{
	struct cnuas_mr *mr = container_of(work, struct cnuas_mr,
					    release_work);

	cnuas_mr_backing_teardown(mr);
	/* RCU-free so a lookup that raced the xa_erase and is still
	 * inside rcu_read_lock() sees a valid (zero-refcount) struct
	 * rather than freed memory. */
	kfree_rcu(mr, rcu);
}

static void cnuas_mr_kref_release(struct kref *ref)
{
	struct cnuas_mr *mr = container_of(ref, struct cnuas_mr, ref);

	/* The final put routinely lands in the RX softirq (a recv WQE
	 * draining, an inflight READ slot retiring) while the teardown
	 * -- ib_umem_release, dma_buf_vunmap -- sleeps. */
	queue_work(cnuas_mr_wq, &mr->release_work);
}

static inline struct cnuas_mr *cnuas_mr_get(struct cnuas_mr *mr)
{
	if (mr)
		kref_get(&mr->ref);
	return mr;
}

static inline void cnuas_mr_put(struct cnuas_mr *mr)
{
	if (mr)
		kref_put(&mr->ref, cnuas_mr_kref_release);
}

/*
 * Resolve a wire key to a referenced MR.
 *
 * kref_get_unless_zero() under rcu_read_lock() is what closes the
 * window between xa_load() and the caller's first dereference: a
 * concurrent ib_dereg_mr() erases the key and drops its reference,
 * and we either win the race and hold a real reference or lose it
 * and report the key as unknown.
 */
static struct cnuas_mr *cnuas_mr_get_by_key(struct cnuas_dev *dev, u32 key)
{
	struct cnuas_mr *mr;

	if (!key)
		return NULL;

	rcu_read_lock();
	mr = xa_load(&dev->mr_xa, key);
	if (mr && !kref_get_unless_zero(&mr->ref))
		mr = NULL;
	rcu_read_unlock();

	return mr;
}

static struct cnuas_mr *cnuas_mr_get_by_lkey(struct cnuas_dev *dev, u32 lkey)
{
	struct cnuas_mr *mr = cnuas_mr_get_by_key(dev, lkey);

	if (mr && mr->lkey != lkey) {
		cnuas_mr_put(mr);
		return NULL;
	}
	return mr;
}

static struct cnuas_mr *cnuas_mr_get_by_rkey(struct cnuas_dev *dev, u32 rkey)
{
	struct cnuas_mr *mr = cnuas_mr_get_by_key(dev, rkey);

	if (mr && mr->rkey != rkey) {
		cnuas_mr_put(mr);
		return NULL;
	}
	return mr;
}

static inline bool cnuas_mr_allows(const struct cnuas_mr *mr, int flags)
{
	return (mr->access_flags & flags) == flags;
}

/* Release a ring slot's MR reference and disarm it. */
static void cnuas_recv_wqe_clear(struct cnuas_recv_wqe *slot)
{
	struct cnuas_mr *mr = slot->mr;

	slot->mr = NULL;
	slot->used = 0;
	cnuas_mr_put(mr);
}

/*
 * Abandon (or finish) a partially-assembled inbound message.
 *
 * The FIRST fragment took a reference on the landing MR and every
 * MIDDLE/LAST reuses it, so every path out of the assembly window --
 * completion, NAK, out-of-sequence, QP teardown -- has to come
 * through here or the MR leaks.
 */
static void cnuas_rx_msg_reset(struct cnuas_qp *qp)
{
	struct cnuas_mr *mr = qp->rx_msg.mr;

	qp->rx_msg.mr = NULL;
	qp->rx_msg.active = false;
	cnuas_mr_put(mr);
}

/*
 * Release an in-flight READ / atomic slot's MR reference.  Caller
 * holds qp->read_inflight_lock; the put itself is deferred work so
 * doing it under the lock is fine.
 */
static void cnuas_read_inflight_clear(struct cnuas_read_inflight *slot)
{
	struct cnuas_mr *mr = slot->mr;

	slot->mr = NULL;
	slot->valid = false;
	slot->kind = CNUAS_INFLIGHT_NONE;
	cnuas_mr_put(mr);
}

/*
 * Translate a consumer virtual address range into an MR-relative
 * offset, rejecting anything that is not fully inside the region.
 * Every SGE and every RETH goes through this.
 */
static int cnuas_mr_offset(const struct cnuas_mr *mr, u64 va, u64 len,
			    u64 *out_off)
{
	u64 off;

	if (!mr)
		return -EINVAL;
	if (va < mr->iova)
		return -ERANGE;

	off = va - mr->iova;
	if (len > mr->length || off > mr->length - len)
		return -ERANGE;

	*out_off = off;
	return 0;
}

static int cnuas_mr_range_ok(const struct cnuas_mr *mr, u64 off, size_t len)
{
	if (!mr)
		return -EINVAL;
	if (len > mr->length || off > mr->length - len)
		return -ERANGE;
	return 0;
}

/* Copy @len bytes out of @mr at @off into @dst. */
static int cnuas_mr_read(const struct cnuas_mr *mr, u64 off, void *dst,
			  size_t len)
{
	int rc = cnuas_mr_range_ok(mr, off, len);

	if (rc)
		return rc;
	if (!len)
		return 0;

	switch (mr->kind) {
	case CNUAS_MR_UMEM: {
		struct scatterlist *sgl = mr->umem->sgt_append.sgt.sgl;
		unsigned int nents = mr->umem->sgt_append.sgt.orig_nents;

		if (sg_pcopy_to_buffer(sgl, nents, dst, len, off) != len)
			return -EIO;
		return 0;
	}
	case CNUAS_MR_DMABUF:
		if (!mr->vmapped)
			return -EIO;
		iosys_map_memcpy_from(dst, &mr->map, mr->dmabuf_offset + off,
				      len);
		return 0;
	}
	return -EINVAL;
}

/* Copy @len bytes from @src into @mr at @off. */
static int cnuas_mr_write(const struct cnuas_mr *mr, u64 off, const void *src,
			   size_t len)
{
	int rc = cnuas_mr_range_ok(mr, off, len);

	if (rc)
		return rc;
	if (!len)
		return 0;

	switch (mr->kind) {
	case CNUAS_MR_UMEM: {
		struct scatterlist *sgl = mr->umem->sgt_append.sgt.sgl;
		unsigned int nents = mr->umem->sgt_append.sgt.orig_nents;

		if (sg_pcopy_from_buffer(sgl, nents, (void *)src, len, off) !=
		    len)
			return -EIO;
		return 0;
	}
	case CNUAS_MR_DMABUF: {
		struct iosys_map dst;

		if (!mr->vmapped)
			return -EIO;
		if (mr->read_only)
			return -EPERM;
		/* iosys_map_memcpy_to takes a mutable map; the copy
		 * does not modify it, so a stack copy keeps the MR's
		 * own mapping const from this side. */
		dst = mr->map;
		iosys_map_memcpy_to(&dst, mr->dmabuf_offset + off, src, len);
		return 0;
	}
	}
	return -EINVAL;
}

/*
 * Apply an 8-byte RC atomic at @off and return the pre-image.
 *
 * Host MRs get a genuine CPU atomic on the kmapped page.  dma-buf
 * MRs get a read-modify-write under cnuas_peer_atomic_lock; see the
 * comment on that lock for exactly what that does and does not
 * guarantee.
 */
static int cnuas_mr_atomic(const struct cnuas_mr *mr, u64 off, bool cmp_swap,
			    u64 compare, u64 swap_or_add, u64 *original)
{
	int rc = cnuas_mr_range_ok(mr, off, sizeof(u64));

	if (rc)
		return rc;
	if (off & 7u)
		return -EINVAL;

	switch (mr->kind) {
	case CNUAS_MR_UMEM: {
		struct scatterlist *sgl = mr->umem->sgt_append.sgt.sgl;
		unsigned int nents = mr->umem->sgt_append.sgt.orig_nents;
		struct page *page = NULL;
		unsigned int page_off = 0;
		u64 cursor = 0;
		u64 *target;
		u8 *kbase;
		unsigned int i;

		for (i = 0; i < nents; i++) {
			struct scatterlist *s = &sgl[i];
			u64 sg_len = sg_dma_len(s) ?: s->length;

			if (off < cursor + sg_len) {
				page = sg_page(s);
				page_off = s->offset +
					   (unsigned int)(off - cursor);
				break;
			}
			cursor += sg_len;
		}
		if (!page)
			return -EFAULT;
		/* IBA's 8-byte alignment rule keeps the target inside
		 * one page on every page size we support; a sender
		 * that straddles anyway is refused rather than
		 * silently split. */
		if (page_off > PAGE_SIZE - sizeof(u64))
			return -EINVAL;

		kbase = kmap_local_page(page);
		target = (u64 *)(kbase + page_off);
		if (cmp_swap)
			*original = cmpxchg(target, compare, swap_or_add);
		else
			*original = (u64)atomic64_fetch_add(
					(s64)swap_or_add,
					(atomic64_t *)target);
		kunmap_local(kbase);
		return 0;
	}
	case CNUAS_MR_DMABUF: {
		unsigned long flags;
		u64 old, new;
		int ret;

		if (mr->read_only)
			return -EPERM;

		spin_lock_irqsave(&cnuas_peer_atomic_lock, flags);
		ret = cnuas_mr_read(mr, off, &old, sizeof(old));
		if (!ret) {
			if (cmp_swap)
				new = (old == compare) ? swap_or_add : old;
			else
				new = old + swap_or_add;
			if (new != old)
				ret = cnuas_mr_write(mr, off, &new,
						      sizeof(new));
		}
		spin_unlock_irqrestore(&cnuas_peer_atomic_lock, flags);
		if (ret)
			return ret;
		*original = old;
		return 0;
	}
	}
	return -EINVAL;
}

/*
 * Link-layer mode (Phase I1 of cnuasnic-ib).
 *
 * "eth" (default): single RoCEv2-over-Ethernet port.  Matches every
 *                  release before this commit; full e2e gate stays
 *                  green and consumers see link_layer Ethernet,
 *                  transport InfiniBand-over-UDP-encap.
 * "ib":            single native-IB port; reports IB_LINK_LAYER_INFINIBAND
 *                  and IBA-only port_immutable.  Datapath (TX/RX) gains
 *                  native-IB framing in Phase I3+I6; until those land,
 *                  loading the module with this mode brings the device
 *                  up but post_send/post_recv return -EOPNOTSUPP for any
 *                  WR (matches the existing "is_roce==false" guard) so
 *                  consumers can still walk the verbs surface.
 * "hybrid":        port 1 = Ethernet/RoCEv2, port 2 = native IB.  Real
 *                  HCAs almost always pick one link layer per port, so
 *                  this matches what users see on production hardware
 *                  that is configured in dual-mode.  Reserved for I4+;
 *                  current code refuses to register the second port.
 */
static char *ib_link_layer = "eth";
module_param(ib_link_layer, charp, 0444);
MODULE_PARM_DESC(ib_link_layer,
		 "Link layer per port: eth (default) | ib | hybrid");

enum cnuas_link_mode {
	CNUAS_LL_ETH = 0,	/* RoCEv2 over Ethernet (default)        */
	CNUAS_LL_IB,		/* native IB-LRH framing on every port   */
	CNUAS_LL_HYBRID,	/* port 1 = ETH, port 2 = IB             */
};

static enum cnuas_link_mode cnuas_ll_mode = CNUAS_LL_ETH;

static enum cnuas_link_mode cnuas_parse_ll_mode(const char *s)
{
	if (!s || !*s)
		return CNUAS_LL_ETH;
	if (!strcmp(s, "ib"))
		return CNUAS_LL_IB;
	if (!strcmp(s, "hybrid"))
		return CNUAS_LL_HYBRID;
	return CNUAS_LL_ETH;
}

/*
 * Return the configured link layer for a given port (1-based, as IBA
 * numbers them).  hybrid: port 1 = ETH, port 2 = IB; everywhere else
 * the mode is global.
 */
static enum rdma_link_layer cnuas_port_link_layer(u32 port_num)
{
	switch (cnuas_ll_mode) {
	case CNUAS_LL_IB:
		return IB_LINK_LAYER_INFINIBAND;
	case CNUAS_LL_HYBRID:
		return (port_num == 2) ? IB_LINK_LAYER_INFINIBAND
				       : IB_LINK_LAYER_ETHERNET;
	case CNUAS_LL_ETH:
	default:
		return IB_LINK_LAYER_ETHERNET;
	}
}

static int cnuas_query_device(struct ib_device *ibdev,
			       struct ib_device_attr *attr,
			       struct ib_udata *udata)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibdev);

	memset(attr, 0, sizeof(*attr));
	attr->fw_ver = 0x000100;
	attr->sys_image_guid = dev->node_guid;
	attr->max_mr_size = U64_MAX;
	attr->page_size_cap = PAGE_SIZE;
	attr->vendor_id = CNUAS_VENDOR_ID;
	attr->vendor_part_id = CNUAS_DEVICE_ID;
	attr->hw_ver = 1;
	attr->max_qp = CNUAS_MAX_QP;
	attr->max_qp_wr = CNUAS_MAX_QP_WR;
	attr->max_send_sge = CNUAS_MAX_SGE;
	attr->max_recv_sge = CNUAS_MAX_SGE;
	attr->max_cq = CNUAS_MAX_CQ;
	attr->max_cqe = CNUAS_MAX_CQE;
	attr->max_mr = CNUAS_MAX_MR;
	attr->max_pd = CNUAS_MAX_PD;
	attr->max_qp_rd_atom = 16;
	attr->max_qp_init_rd_atom = 16;
	/* IB_ATOMIC_HCA: ordered with other accesses on the same HCA,
	 * which we satisfy because the responder runs the cmpxchg
	 * inside its NAPI softirq under the QP's serialised RX
	 * dispatch (single in-flight atomic per QP per IBA C9-104).
	 * IB_ATOMIC_GLOB would additionally require ordering against
	 * non-RDMA CPU accesses across hosts -- not relevant in our
	 * single-host emulator.
	 */
	attr->atomic_cap = IB_ATOMIC_HCA;
	attr->max_pkeys = 1;
	/* SRQ (cnuasnic-srq): one SRQ per PD is enough for any
	 * single-server scaling pattern; cap is informational --
	 * libibverbs uses it to size its internal handle table.
	 */
	attr->max_srq = CNUAS_MAX_QP;
	attr->max_srq_wr = CNUAS_MAX_QP_WR;
	attr->max_srq_sge = CNUAS_MAX_SGE;
	/* UD multicast (cnuasnic-ud-mcast).  No hard cap on attached QPs
	 * per group; the per-dev mcast_list is just a linked-list,
	 * walked under RCU on the RX fan-out.  Cap the group count
	 * generously -- libibverbs uses these only for sanity bounds.
	 */
	attr->max_mcast_grp = 256;
	attr->max_mcast_qp_attach = CNUAS_MAX_QP;
	attr->max_total_mcast_qp_attach =
		attr->max_mcast_grp * attr->max_mcast_qp_attach;

	return 0;
}

static int cnuas_query_port(struct ib_device *ibdev, u32 port_num,
			     struct ib_port_attr *attr)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibdev);
	bool link_up = dev->netdev ? netif_carrier_ok(dev->netdev) : false;
	enum rdma_link_layer ll = cnuas_port_link_layer(port_num);

	memset(attr, 0, sizeof(*attr));
	attr->state = link_up ? IB_PORT_ACTIVE : IB_PORT_DOWN;
	attr->max_mtu = IB_MTU_4096;
	attr->active_mtu = IB_MTU_4096;
	attr->lid = dev->lid;
	attr->sm_lid = 1;
	attr->lmc = 0;
	/* IBA C9-? : max_msg_sz is the RC message budget, not the
	 * wire frame budget.  RC fragments long messages into
	 * FIRST + N*MIDDLE + LAST sequences (see cnuas_post_send),
	 * so we can advertise the full IBA-spec maximum of 2^31 - 1
	 * bytes.  Perftest gates its --size argument against this
	 * value, so capping it at CNUAS_MAX_FRAME (9216) used to
	 * make ib_write_bw -s 16384 fail at QP create.
	 */
	attr->max_msg_sz = 0x7fffffff;
	attr->pkey_tbl_len = 1;
	attr->gid_tbl_len = (ll == IB_LINK_LAYER_INFINIBAND)
			    ? 1 : CNUAS_GID_TBL_LEN;
	attr->port_cap_flags = IB_PORT_CM_SUP | IB_PORT_REINIT_SUP;
	if (ll == IB_LINK_LAYER_INFINIBAND) {
		/*
		 * Native IB ports advertise SM capability so userspace
		 * libibumad / ibstat / sminfo accept the device as a
		 * managed subnet member.  Phase I5 adds the actual
		 * SMA stub that responds to GetPortInfo / GetNodeInfo
		 * MADs; this flag just announces the capability.
		 */
		attr->port_cap_flags |= IB_PORT_SM
				      | IB_PORT_NOTICE_SUP
				      | IB_PORT_TRAP_SUP;
	}
	attr->max_vl_num = 1;
	attr->subnet_timeout = 0;
	attr->phys_state = link_up ? IB_PORT_PHYS_STATE_LINK_UP :
				     IB_PORT_PHYS_STATE_DISABLED;
	attr->active_speed = IB_SPEED_EDR;
	attr->active_width = IB_WIDTH_4X;

	return 0;
}

static int cnuas_query_gid(struct ib_device *ibdev, u32 port_num,
			    int index, union ib_gid *gid)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibdev);

	if (index != 0)
		return -EINVAL;

	*gid = dev->gid;
	return 0;
}

/*
 * Link layer per port.
 *
 * Cnuas was originally RoCEv2-only (Ethernet link layer); modern
 * builds add native-IB support via the ib_link_layer= module param
 * (eth | ib | hybrid).  ib_core decides between the RoCE GID-table
 * machinery and the IB SMA/SA path based on what we return here, so
 * this single call dictates the entire fabric character of the port.
 */
static enum rdma_link_layer cnuas_get_link_layer(struct ib_device *ibdev,
						  u32 port_num)
{
	return cnuas_port_link_layer(port_num);
}

static int cnuas_query_pkey(struct ib_device *ibdev, u32 port_num,
			     u16 index, u16 *pkey)
{
	if (index != 0)
		return -EINVAL;

	*pkey = 0xFFFF;
	return 0;
}

/*
 * SMA GET handlers (Phase I5b of cnuasnic-ib).
 *
 * Real responders for the attributes that opensm + smpquery +
 * ibnetdiscover poll on every IB port discovery sweep:
 *
 *   NodeDescription   - 64 ASCII bytes identifying the node
 *   NodeInfo          - vendor, GUIDs, port count, base/class version
 *   PortInfo          - per-port state, LID, LMC, MTU, link width, etc.
 *   PKeyTable         - partition keys (we support only the default 0xFFFF)
 *   GUIDInfo          - additional port GUIDs (we have only the base one)
 *
 * Wire format follows IBA Vol1 §14.  Each handler fills @smp->data
 * (the 64-byte attribute payload) starting at offset 0; the per-
 * attribute struct sizes are < 64 B which is the SMP data window.
 *
 * Conventions inherited from the IBA-canonical responders (mlx4,
 * mlx5) which we mirror so userspace tooling sees consistent
 * results:
 *   * partition_cap = 1     (one P_Key partition: 0xFFFF)
 *   * vendor_id     = 0x1AF4 (Red Hat/Qumranet, emulated; experimental)
 *   * device_id     = 0x10F0 (Cnuas RoCE-IB-vNIC)
 *   * sys_guid = node_guid (single-port CA convention)
 *   * port_guid = node_guid + port_num - 1
 */

static void cnuas_sma_handle_node_desc(struct cnuas_dev *dev,
					struct ib_smp *smp)
{
	/* Description is just a 64-byte field, NUL-padded.  IBA
	 * convention: human-readable identifier; we use the kernel
	 * device's node_desc which sysfs maintains.
	 */
	memset(smp->data, 0, IB_SMP_DATA_SIZE);
	strncpy((char *)smp->data, dev->ibdev.node_desc,
		IB_DEVICE_NODE_DESC_MAX);
}

static void cnuas_sma_handle_node_info(struct cnuas_dev *dev,
					u32 port_num, struct ib_smp *smp)
{
	struct ib_node_info *ni = (struct ib_node_info *)smp->data;

	memset(smp->data, 0, IB_SMP_DATA_SIZE);

	ni->base_version  = IB_MGMT_BASE_VERSION;
	ni->class_version = 1;
	ni->node_type     = RDMA_NODE_IB_CA;
	ni->num_ports     = dev->ibdev.phys_port_cnt;
	/* On a single-port CA the system / node / port GUIDs are
	 * conventionally derived from the same EUI-64.  Real HCAs
	 * use the same value for sys_guid + node_guid; port_guid
	 * differs by port_num - 1.  We have one port so they're
	 * all equal.
	 */
	ni->sys_guid      = cpu_to_be64(dev->node_guid);
	ni->node_guid     = cpu_to_be64(dev->node_guid);
	ni->port_guid     = cpu_to_be64(dev->node_guid + port_num - 1);
	ni->partition_cap = cpu_to_be16(1);
	ni->device_id     = cpu_to_be16(CNUAS_DEVICE_ID);
	ni->revision      = cpu_to_be32(1);
	ni->local_port_num = (u8)port_num;
	/* IBA encodes vendor_id as 3 bytes; we hold a 16-bit
	 * CNUAS_VENDOR_ID so zero-extend the high byte.
	 */
	ni->vendor_id[0]  = 0;
	ni->vendor_id[1]  = (CNUAS_VENDOR_ID >> 8) & 0xff;
	ni->vendor_id[2]  = CNUAS_VENDOR_ID & 0xff;
}

static void cnuas_sma_handle_port_info(struct cnuas_dev *dev,
					u32 port_num, struct ib_smp *smp)
{
	struct ib_port_info *pi = (struct ib_port_info *)smp->data;
	bool link_up = dev->netdev ? netif_carrier_ok(dev->netdev) : false;

	memset(smp->data, 0, IB_SMP_DATA_SIZE);

	pi->mkey       = 0;
	pi->gid_prefix = cpu_to_be64(0xfe80000000000000ULL);
	pi->lid        = cpu_to_be16(dev->lid);
	pi->sm_lid     = cpu_to_be16(1);
	/* cap_mask: IB Spec Annex A4.3.1.  We surface the same
	 * caps we report in query_port (CM, REINIT, SM/Notice/Trap
	 * on native-IB ports).  Bits are big-endian on the wire.
	 */
	pi->cap_mask   = cpu_to_be32(IB_PORT_CM_SUP
				   | IB_PORT_REINIT_SUP
				   | IB_PORT_SM
				   | IB_PORT_NOTICE_SUP
				   | IB_PORT_TRAP_SUP);
	pi->diag_code  = 0;
	pi->mkey_lease_period = 0;
	pi->local_port_num = (u8)port_num;

	/* link_width: bits[7:4] = enabled, bits[3:0] = supported.
	 * 0x01 = 1X, 0x02 = 4X, 0x04 = 8X, 0x08 = 12X.  We claim 4X.
	 */
	pi->link_width_enabled    = 0x02;
	pi->link_width_supported  = 0x02;
	pi->link_width_active     = link_up ? 0x02 : 0;
	/* linkspeed_portstate: high 4 = speed, low 4 = port state.
	 * The 4-bit speed field encodes legacy speeds only
	 * (1=SDR, 2=DDR, 4=QDR); EDR/HDR/NDR use the
	 * link_speed_ext field which we leave zero.  Claim QDR-
	 * equivalent (4) so the value fits the 4-bit slot.
	 * Port state: 1 = DOWN, 2 = INIT, 3 = ARMED, 4 = ACTIVE.
	 */
	pi->linkspeed_portstate = (4 << 4) | (link_up ? 4 : 1);
	/* portphysstate_linkdown: high 4 = physical state
	 * (5=LinkUp, 3=Disabled), low 4 = link-down default state.
	 */
	pi->portphysstate_linkdown = ((link_up ? 5 : 3) << 4) | 2;
	/* mkeyprot_resv_lmc: high 2 = mkey protect, mid 3 = resv,
	 * low 3 = LMC.  LMC=0 (single LID per port).
	 */
	pi->mkeyprot_resv_lmc = 0;
	/* linkspeedactive_enabled: high 4 = active speed,
	 * low 4 = enabled speeds.  4 = QDR.
	 */
	pi->linkspeedactive_enabled = (4 << 4) | 4;
	/* neighbormtu_mastersmsl: high 4 = neighbor MTU
	 * (5 = 4096 bytes), low 4 = master SM SL.
	 */
	pi->neighbormtu_mastersmsl = (5 << 4) | 0;
	/* vlcap_inittype: high 4 = VL cap (1 = VL0 only), low 4 = init type. */
	pi->vlcap_inittype = (1 << 4) | 0;
	pi->vl_high_limit = 0;
	pi->vl_arb_high_cap = 0;
	pi->vl_arb_low_cap = 0;
	/* inittypereply_mtucap: high 4 = init type reply, low 4 =
	 * MTU cap (5 = 4096).
	 */
	pi->inittypereply_mtucap = 5;
	pi->vlstallcnt_hoqlife = 0;
	pi->operationalvl_pei_peo_fpi_fpo = (1 << 4);  /* 1 op VL */
	pi->mkey_violations = 0;
	pi->pkey_violations = 0;
	pi->qkey_violations = 0;
	pi->guid_cap = 1;
	pi->clientrereg_resv_subnetto = 18;  /* 4.096us * 2^18 = ~1s */
	pi->resv_resptimevalue = 14;          /* 4.096us * 2^14 = ~67ms */
	pi->localphyerrors_overrunerrors = 0;
}

static void cnuas_sma_handle_pkey_table(struct ib_smp *smp)
{
	__be16 *pkeys = (__be16 *)smp->data;
	int i;

	/* 32 P_Keys per SMP block (block_num in attr_mod selects
	 * which 32-entry slab).  We only have one P_Key (0xFFFF
	 * for partition full membership) and ignore block_num
	 * because every block beyond the first is zeros.
	 */
	memset(smp->data, 0, IB_SMP_DATA_SIZE);
	pkeys[0] = cpu_to_be16(0xFFFF);
	(void)i;
}

static void cnuas_sma_handle_guid_info(struct cnuas_dev *dev,
					struct ib_smp *smp)
{
	__be64 *guids = (__be64 *)smp->data;

	/* IBA: 8 GUIDs per SMP block; we only synthesise the one we
	 * already exposed via node_guid.  Slot 0 = base GUID; the
	 * remaining 7 stay zero (= "not used").
	 */
	memset(smp->data, 0, IB_SMP_DATA_SIZE);
	guids[0] = cpu_to_be64(dev->node_guid);
}

static void cnuas_sma_handle_sl_to_vl(struct ib_smp *smp)
{
	/* 16 SL-to-VL entries, each 4 bits, packed into 8 bytes.
	 * Identity mapping: SL 0..7 -> VL 0..7; SL 8..15 -> VL 0
	 * (because we only support 1 VL).
	 */
	memset(smp->data, 0, IB_SMP_DATA_SIZE);
	/* Single VL: map every SL to VL 0 by leaving the whole
	 * table zero.
	 */
}

static void cnuas_sma_handle_vl_arb_table(struct ib_smp *smp)
{
	/* VL arbitration weights.  Single VL -> all-zero is
	 * correct (no contention).
	 */
	memset(smp->data, 0, IB_SMP_DATA_SIZE);
}

/* ---- SET handlers (Phase I5c) ---------------------------------
 *
 * IBA Vol1 §14.2.4: every successful SET responds with the
 * post-state attribute payload so the SM can confirm the write
 * took.  Our SET handlers therefore mutate the device, then call
 * the matching GET handler to fill out_smp->data with the new
 * value.  Unsupported writes silently no-op and reply with the
 * current state (treated by the SM as "applied with no change").
 */

static void cnuas_sma_set_node_desc(struct cnuas_dev *dev,
				     const struct ib_smp *in_smp,
				     struct ib_smp *out_smp)
{
	/* NodeDescription is a 64-byte ASCII string.  The SM is
	 * allowed to overwrite it (rare; mostly a documentation
	 * hook for admins) and we honour it so the SM-supplied
	 * description shows up in /sys/class/infiniband/<dev>/node_desc.
	 */
	memcpy(dev->ibdev.node_desc, in_smp->data,
	       IB_DEVICE_NODE_DESC_MAX);
	/* Guarantee NUL termination -- the SM may send full
	 * 64 bytes of non-NUL data.
	 */
	dev->ibdev.node_desc[IB_DEVICE_NODE_DESC_MAX - 1] = '\0';
	cnuas_sma_handle_node_desc(dev, out_smp);
}

static void cnuas_sma_set_port_info(struct cnuas_dev *dev,
				     u32 port_num,
				     const struct ib_smp *in_smp,
				     struct ib_smp *out_smp)
{
	const struct ib_port_info *in_pi =
		(const struct ib_port_info *)in_smp->data;
	u16 new_lid = be16_to_cpu(in_pi->lid);

	/* IBA C14-15: SM may program our LID through SET PortInfo.
	 * Zero is the "no change" sentinel some SMs use for the
	 * pre-discovery probe; only apply non-zero values.
	 *
	 * 0xffff is the permissive-LID and never a valid unicast
	 * assignment; reject it.
	 */
	if (new_lid != 0 && new_lid != 0xffff) {
		if (dev->lid != new_lid) {
			pr_info("cnuas_ib: SM assigned LID %u (was %u) on port %u\n",
				new_lid, dev->lid, port_num);
			dev->lid = new_lid;
		}
	}

	/* Other PortInfo fields (mkey, sm_lid, cap_mask write bits,
	 * link_width_enabled, linkspeed_enabled) are mostly knobs we
	 * don't honour today -- our wire speeds are fixed by the
	 * software emulator.  Accept them silently; the GET response
	 * below reports our current state, which the SM treats as
	 * "we tried; this is what we got".
	 */

	cnuas_sma_handle_port_info(dev, port_num, out_smp);
}

/*
 * Directed-route SMP path advance (Phase I5c).
 *
 * IBA Vol1 §14.2.2: every DR-SMP carries a 64-entry initial_path
 * array of port numbers describing the hop-by-hop route from the
 * SM to the destination, plus a 1-byte hop_ptr (current position)
 * and hop_cnt (total hop count).  When a hop arrives:
 *
 *   * Outbound (D bit clear in status): the receiver checks that
 *     it is the destination by hop_ptr == hop_cnt + 1 (we are
 *     past the last entry).  If we're not the destination, the
 *     port number at initial_path[hop_ptr] tells us where to
 *     forward; advance hop_ptr by one and send out that port.
 *
 *   * Return (D bit set): we are walking the return_path array
 *     in reverse on the way back to the SM; we don't generate
 *     these as a CA, only switches do.
 *
 * A CA terminates the path: it's always the last hop, so it just
 * needs to validate "we're at the end" and process the SMP as if
 * it were a LID-routed one.  If validation fails we silently
 * drop -- a malformed DR-SMP is not the SM's fault, it's a
 * topology drift the SM will re-discover on the next sweep.
 */
static bool cnuas_dr_smp_terminates_here(const struct ib_smp *smp)
{
	/* A CA is always the last hop of an outbound DR-SMP, so
	 * hop_ptr should equal hop_cnt by the time we receive it.
	 * (mlx4 / hns_roce use the same single-bound check.)
	 */
	return smp->hop_ptr == smp->hop_cnt;
}

/*
 * process_mad (Phases I5a + I5b + I5c of cnuasnic-ib).
 *
 * ib_core's MAD subsystem hands us every MAD it receives on QP0
 * (SMI -- IB_MGMT_CLASS_SUBN_LID_ROUTED / SUBN_DIRECTED_ROUTE)
 * and QP1 (GSI -- everything else: SA, CM, PMA, ...).
 *
 * I5b added GET responders for NodeDescription, NodeInfo,
 * PortInfo, PKeyTable, GUIDInfo, SLtoVL, VLArbTable.
 * I5c adds SET handlers (PortInfo for SM-driven LID assignment,
 * NodeDescription for admin override) and accepts directed-route
 * SMPs that terminate at this CA.
 *
 * Return value contract (drivers/infiniband/core/mad.c):
 *   IB_MAD_RESULT_SUCCESS                       - acknowledged, no reply
 *   IB_MAD_RESULT_SUCCESS | IB_MAD_RESULT_REPLY - filled out_mad, please send
 *   IB_MAD_RESULT_FAILURE                       - malformed / refuse
 */
static int cnuas_process_mad(struct ib_device *ibdev, int mad_flags,
			      u32 port_num, const struct ib_wc *in_wc,
			      const struct ib_grh *in_grh,
			      const struct ib_mad *in_mad,
			      struct ib_mad *out_mad,
			      size_t *out_mad_size,
			      u16 *out_mad_pkey_index)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibdev);
	const struct ib_smp *in_smp = (const struct ib_smp *)in_mad;
	struct ib_smp *out_smp = (struct ib_smp *)out_mad;
	u8 method, mgmt_class;
	bool is_dr;

	(void)mad_flags;
	(void)in_wc;
	(void)in_grh;
	(void)out_mad_pkey_index;

	mgmt_class = in_mad->mad_hdr.mgmt_class;
	if (mgmt_class != IB_MGMT_CLASS_SUBN_LID_ROUTED &&
	    mgmt_class != IB_MGMT_CLASS_SUBN_DIRECTED_ROUTE)
		return IB_MAD_RESULT_SUCCESS;

	is_dr = (mgmt_class == IB_MGMT_CLASS_SUBN_DIRECTED_ROUTE);

	/* DR-SMP validation: we must be the terminal hop.  If a
	 * switch forwarded us a DR-SMP that's still in transit we
	 * silently drop it (we're a CA; we don't have a forwarding
	 * table to relay further).
	 */
	if (is_dr && !cnuas_dr_smp_terminates_here(in_smp))
		return IB_MAD_RESULT_SUCCESS;

	method = in_mad->mad_hdr.method;
	if (method != IB_MGMT_METHOD_GET && method != IB_MGMT_METHOD_SET)
		return IB_MAD_RESULT_SUCCESS;

	/* Copy header + reserved bytes verbatim into the response,
	 * then flip method to GET_RESP (IBA: SET also returns
	 * GET_RESP carrying the post-set state).  Reserved bytes
	 * (TID, attr_mod, dr_slid, dr_dlid, initial_path,
	 * return_path) MUST round-trip unchanged.
	 */
	memcpy(out_smp, in_smp, sizeof(*out_smp));
	out_smp->method = IB_MGMT_METHOD_GET_RESP;
	out_smp->status = 0;
	/* For DR-SMPs the D bit flips on the way back; ib_core's
	 * agent_send_response handles that for us.  hop_ptr also
	 * resets on the return; same.
	 */

	if (out_mad_size)
		*out_mad_size = sizeof(*out_mad);

	switch (in_mad->mad_hdr.attr_id) {
	case IB_SMP_ATTR_NODE_DESC:
		if (method == IB_MGMT_METHOD_SET)
			cnuas_sma_set_node_desc(dev, in_smp, out_smp);
		else
			cnuas_sma_handle_node_desc(dev, out_smp);
		break;
	case IB_SMP_ATTR_NODE_INFO:
		/* IBA: NodeInfo is GET-only (the SM cannot rewrite
		 * our identity).  SET requests on it are a protocol
		 * error; we just echo current state and let the SM
		 * notice the unchanged data.
		 */
		cnuas_sma_handle_node_info(dev, port_num, out_smp);
		break;
	case IB_SMP_ATTR_PORT_INFO:
		if (method == IB_MGMT_METHOD_SET)
			cnuas_sma_set_port_info(dev, port_num, in_smp,
						 out_smp);
		else
			cnuas_sma_handle_port_info(dev, port_num, out_smp);
		break;
	case IB_SMP_ATTR_PKEY_TABLE:
		/* SET PKeyTable would let the SM partition us; we
		 * only support the default-partition 0xFFFF, so any
		 * SET just echoes the current single-entry table.
		 */
		cnuas_sma_handle_pkey_table(out_smp);
		break;
	case IB_SMP_ATTR_GUID_INFO:
		/* SET GUIDInfo would let the SM add additional port
		 * GUIDs (alias GIDs); single-GUID port for now, so
		 * SET is a no-op.
		 */
		cnuas_sma_handle_guid_info(dev, out_smp);
		break;
	case IB_SMP_ATTR_SL_TO_VL_TABLE:
		cnuas_sma_handle_sl_to_vl(out_smp);
		break;
	case IB_SMP_ATTR_VL_ARB_TABLE:
		cnuas_sma_handle_vl_arb_table(out_smp);
		break;
	default:
		return IB_MAD_RESULT_SUCCESS;
	}

	return IB_MAD_RESULT_SUCCESS | IB_MAD_RESULT_REPLY;
}

static int cnuas_alloc_ucontext(struct ib_ucontext *ibctx,
				 struct ib_udata *udata)
{
	return 0;
}

static void cnuas_dealloc_ucontext(struct ib_ucontext *ibctx)
{
}

static int cnuas_alloc_pd(struct ib_pd *ibpd, struct ib_udata *udata)
{
	return 0;
}

static int cnuas_dealloc_pd(struct ib_pd *ibpd, struct ib_udata *udata)
{
	return 0;
}

static void cnuas_cq_add_entry_full(struct cnuas_cq *cq, u32 qp_num,
				     u64 wr_id, u32 byte_len,
				     enum ib_wc_status status,
				     enum ib_wc_opcode opcode,
				     u32 wc_flags, u32 src_qp)
{
	struct cnuas_cqe *entry;
	unsigned long flags;

	spin_lock_irqsave(&cq->lock, flags);

	if (cq->tail - cq->head >= cq->num_entries) {
		cq->overruns++;
		spin_unlock_irqrestore(&cq->lock, flags);
		pr_warn_ratelimited("cnuas_ib: CQ overrun (head=%u tail=%u num=%u) dropping CQE for qp %u wr_id 0x%llx\n",
				    cq->head, cq->tail, cq->num_entries,
				    qp_num, (unsigned long long)wr_id);
		return;
	}

	entry = &cq->entries[cq->tail % cq->num_entries];
	entry->qp_num = qp_num;
	entry->wr_id_lo = lower_32_bits(wr_id);
	entry->wr_id_hi = upper_32_bits(wr_id);
	entry->byte_len = byte_len;
	entry->status = status;
	entry->opcode = opcode;
	entry->wc_flags = wc_flags;
	entry->src_qp = src_qp;
	cq->tail++;

	spin_unlock_irqrestore(&cq->lock, flags);
}

static void cnuas_cq_add_entry(struct cnuas_cq *cq, u32 qp_num,
				u64 wr_id, u32 byte_len,
				enum ib_wc_status status,
				enum ib_wc_opcode opcode)
{
	/*
	 * RC/UC path: src_qp == 0 in the CQE means "use local qp_num"
	 * at poll-time (the peer's QPN is fixed for the connection
	 * lifetime, so reporting our own qp_num as src_qp matches
	 * what most consumers expect for these transports).
	 */
	cnuas_cq_add_entry_full(cq, qp_num, wr_id, byte_len, status,
				 opcode, 0, 0);
}

static int cnuas_create_cq(struct ib_cq *ibcq,
			    const struct ib_cq_init_attr *attr,
			    struct uverbs_attr_bundle *attrs)
{
	struct cnuas_cq *cq = to_cnuas_cq(ibcq);
	u32 num_entries = attr->cqe;

	if (num_entries > CNUAS_MAX_CQE)
		return -EINVAL;

	/*
	 * IBA semantics: the consumer asks for AT LEAST `cqe` entries,
	 * the HCA may provide more.  Real HW maps the CQE buffer to
	 * userspace and userspace polls without an ioctl; CnuasNIC's
	 * software model puts the buffer in kernel memory and forces
	 * userspace through IB_USER_VERBS_CMD_POLL_CQ for each poll.
	 *
	 * For RC atomic / READ traffic the kernel can generate CQEs
	 * faster than userspace can ioctl-poll them (each request's
	 * response is processed entirely in our NAPI softirq, no
	 * external network round-trip latency to throttle things), so
	 * a CQ sized exactly == tx_depth races into overrun before
	 * userspace drains.  Pad to 4x the requested depth (with a
	 * 256-entry floor) so we have headroom for that race.  The
	 * consumer's accounting still uses the value it requested, so
	 * this is purely a safety net.
	 */
	num_entries = roundup_pow_of_two(max_t(u32, num_entries, 64));
	num_entries = max_t(u32, num_entries * 4, 256);
	if (num_entries > CNUAS_MAX_CQE)
		num_entries = CNUAS_MAX_CQE;

	cq->entries = kcalloc(num_entries, sizeof(struct cnuas_cqe), GFP_KERNEL);
	if (!cq->entries)
		return -ENOMEM;

	cq->num_entries = num_entries;
	cq->head = 0;
	cq->tail = 0;
	cq->overruns = 0;
	spin_lock_init(&cq->lock);

	return 0;
}

static int cnuas_destroy_cq(struct ib_cq *ibcq, struct ib_udata *udata)
{
	struct cnuas_cq *cq = to_cnuas_cq(ibcq);

	kfree(cq->entries);
	return 0;
}

static int cnuas_poll_cq(struct ib_cq *ibcq, int num_entries,
			  struct ib_wc *wc)
{
	struct cnuas_cq *cq = to_cnuas_cq(ibcq);
	struct cnuas_dev *dev = to_cnuas_dev(ibcq->device);
	unsigned long flags;
	int polled = 0;

	spin_lock_irqsave(&cq->lock, flags);

	while (polled < num_entries && cq->head != cq->tail) {
		struct cnuas_cqe *entry = &cq->entries[cq->head % cq->num_entries];
		struct cnuas_qp *qp;

		wc[polled].wr_id = ((u64)entry->wr_id_hi << 32) | entry->wr_id_lo;
		wc[polled].status = entry->status;
		wc[polled].opcode = entry->opcode;
		wc[polled].byte_len = entry->byte_len;
		/* UD recv puts the peer's QPN in entry->src_qp; other
		 * paths leave it zero and we fall back to the local
		 * qp_num (matches the previous behaviour).
		 */
		wc[polled].src_qp = entry->src_qp ?
				    entry->src_qp : entry->qp_num;
		wc[polled].pkey_index = 0;
		wc[polled].slid = 0;
		wc[polled].sl = 0;
		wc[polled].dlid_path_bits = 0;
		wc[polled].port_num = 1;
		wc[polled].wc_flags = entry->wc_flags;

		/*
		 * uverbs's copy_wc_to_user() dereferences wc->qp->qp_num
		 * before sending the completion to user space; we MUST
		 * resolve the QP from the qp_num stashed in the CQE.
		 * Walk the per-dev hash under RCU just like the RX
		 * notifier does.
		 */
		wc[polled].qp = NULL;
		rcu_read_lock();
		{
			struct cnuas_qp *cur;
			struct hlist_head *bucket =
				&dev->qp_hash[entry->qp_num & CNUAS_QP_HASH_MASK];

			hlist_for_each_entry_rcu(cur, bucket, hash_node) {
				if (cur->qp_num == entry->qp_num) {
					qp = cur;
					wc[polled].qp = &qp->ibqp;
					break;
				}
			}
		}
		rcu_read_unlock();

		cq->head++;
		polled++;
	}

	spin_unlock_irqrestore(&cq->lock, flags);
	return polled;
}

static int cnuas_req_notify_cq(struct ib_cq *ibcq,
				enum ib_cq_notify_flags flags)
{
	return 0;
}

static int cnuas_create_qp(struct ib_qp *ibqp,
			    struct ib_qp_init_attr *attr,
			    struct ib_udata *udata)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibqp->device);
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	u32 ring_size = 0;

	/*
	 * Accept RC, UD, plus the two special MAD QP types ib_core
	 * needs to manage subnet (QP0 = SMI) and general management
	 * (QP1 = GSI) traffic.  Both special types are UD under the
	 * hood -- they carry MAD payloads in unreliable datagrams
	 * with fixed well-known QPNs.  This is required for
	 * ib_register_mad_agent() to succeed; without it ib_core
	 * never opens the MAD subsystem for this device and tools
	 * like sminfo / ibnetdiscover have nothing to talk to.
	 */
	if (attr->qp_type != IB_QPT_RC &&
	    attr->qp_type != IB_QPT_UD &&
	    attr->qp_type != IB_QPT_SMI &&
	    attr->qp_type != IB_QPT_GSI)
		return -EOPNOTSUPP;

	if (attr->cap.max_send_wr > CNUAS_MAX_QP_WR ||
	    attr->cap.max_recv_wr > CNUAS_MAX_QP_WR)
		return -EINVAL;
	qp->dev = dev;
	qp->send_cq = to_cnuas_cq(attr->send_cq);
	qp->recv_cq = to_cnuas_cq(attr->recv_cq);
	qp->qp_type = attr->qp_type;
	qp->state = CNUAS_QP_STATE_RESET;
	/* UD-family QPs (UD, SMI, GSI) don't carry a connection-wide
	 * AH; modify_qp doesn't set IB_QP_AV, so qp->is_roce would
	 * otherwise stay false and the post_send guard rejects every
	 * WR.  Mark them all UD-like for routing-state purposes.
	 */
	if (attr->qp_type == IB_QPT_UD ||
	    attr->qp_type == IB_QPT_SMI ||
	    attr->qp_type == IB_QPT_GSI)
		qp->is_roce = true;

	spin_lock_init(&qp->sq_lock);
	spin_lock_init(&qp->rq_lock);

	/* H3 reliability state: empty queue, timer wired but inert
	 * (only fires once we get an unacked entry on the list).
	 * Retry parameters get their real values from modify_qp(RTS);
	 * apply defaults now so an early send (illegal but defensive)
	 * doesn't divide by zero.
	 *
	 * Send window keeps 2x the consumer's max_send_wr in flight.
	 * Userspace already throttles its own in-flight count to
	 * tx_depth; our larger window absorbs the natural drift
	 * between when we retire an unacked entry (ACK absorbed)
	 * and when userspace's poll_cq actually observes the CQE.
	 * Without that headroom perftest's bandwidth tests (which
	 * sit exactly at scnt-ccnt == tx_depth) hit ENOMEM at the
	 * race boundary.
	 */
	spin_lock_init(&qp->unacked_lock);
	INIT_LIST_HEAD(&qp->unacked_list);
	qp->unacked_count = 0;
	qp->max_send_window = attr->cap.max_send_wr ?
			      min_t(u32, attr->cap.max_send_wr * 2u,
				    CNUAS_MAX_QP_WR) :
			      CNUAS_DEFAULT_SEND_WINDOW;
	qp->in_flight_wrs = 0;
	qp->sq_sig_all = (attr->sq_sig_type == IB_SIGNAL_ALL_WR);
	qp->last_acked_psn = 0;
	timer_setup(&qp->retry_timer, cnuas_qp_retransmit_timer_fn, 0);
	qp->retry_timer_jiffies =
		msecs_to_jiffies(CNUAS_DEFAULT_RETRY_TIMER_MS);
	qp->retry_cnt_remaining = CNUAS_DEFAULT_RETRY_CNT;
	qp->rnr_retry_cnt_remaining = CNUAS_DEFAULT_RNR_RETRY;
	qp->min_rnr_timer = 0;

	/* Default path MTU: the largest IB-spec value.  Real value
	 * comes from attr->path_mtu at modify_qp(RTR); this default
	 * keeps an early (illegal but defensive) post_send from
	 * fragmenting unnecessarily.
	 */
	qp->path_mtu_bytes = 4096;

	/* Multi-packet RX assembly state starts inert. */
	memset(&qp->rx_msg, 0, sizeof(qp->rx_msg));

	/* Requester-side RDMA READ tracking.  Pre-allocate the slot
	 * array so post_send / response RX never have to GFP_KERNEL
	 * in atomic context.
	 */
	spin_lock_init(&qp->read_inflight_lock);
	qp->read_inflight =
		kcalloc(CNUAS_READ_INFLIGHT_SLOTS,
			sizeof(*qp->read_inflight), GFP_KERNEL);
	if (!qp->read_inflight)
		return -ENOMEM;
	qp->read_inflight_mask = CNUAS_READ_INFLIGHT_SLOTS - 1;

	/* Receive ring: power-of-two depth so head/tail indices wrap
	 * cleanly under (idx & (size-1)).  attr->cap.max_recv_wr of
	 * zero is legal (SQ-only QP) and yields a NULL ring.
	 *
	 * SRQ takes precedence: if the consumer bound an SRQ at QP
	 * create time, the per-QP recv_ring is left NULL and inbound
	 * SENDs draw from qp->srq instead (see cnuas_rx_handle_data).
	 */
	qp->srq = attr->srq ? to_cnuas_srq(attr->srq) : NULL;
	if (!qp->srq && attr->cap.max_recv_wr) {
		ring_size = roundup_pow_of_two(attr->cap.max_recv_wr);
		qp->recv_ring = kcalloc(ring_size, sizeof(*qp->recv_ring),
					GFP_KERNEL);
		if (!qp->recv_ring)
			return -ENOMEM;
		qp->recv_ring_size = ring_size;
		qp->recv_head = 0;
		qp->recv_tail = 0;
	}

	INIT_HLIST_NODE(&qp->hash_node);

	spin_lock(&dev->qp_lock);
	/*
	 * IBA reserves QPN 0 for SMI (subnet management) and QPN 1
	 * for GSI (general management); every other QP gets a number
	 * from our running counter.  ib_register_mad_agent() in
	 * ib_core looks up these QPs by type and expects the
	 * special QPNs, so we must hand them out exactly here.
	 *
	 * Our regular allocator starts at CNUAS_QPN_USER_BASE so
	 * the well-known 0 and 1 are never colonized by a UD/RC
	 * consumer; if both special QPs get destroyed and re-created
	 * (rare), we still hand them back at 0/1 because the type
	 * dictates the number, not the counter.
	 */
	if (attr->qp_type == IB_QPT_SMI) {
		qp->qp_num = 0;
	} else if (attr->qp_type == IB_QPT_GSI) {
		qp->qp_num = 1;
	} else {
		if (dev->next_qp_num < CNUAS_QPN_USER_BASE)
			dev->next_qp_num = CNUAS_QPN_USER_BASE;
		qp->qp_num = dev->next_qp_num++;
	}
	hlist_add_head_rcu(&qp->hash_node,
			   &dev->qp_hash[qp->qp_num & CNUAS_QP_HASH_MASK]);
	spin_unlock(&dev->qp_lock);

	ibqp->qp_num = qp->qp_num;

	return 0;
}

static int cnuas_modify_qp(struct ib_qp *ibqp,
			    struct ib_qp_attr *attr,
			    int attr_mask,
			    struct ib_udata *udata)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);

	if (attr_mask & IB_QP_STATE) {
		switch (attr->qp_state) {
		case IB_QPS_INIT:
			qp->state = CNUAS_QP_STATE_INIT;
			break;
		case IB_QPS_RTR:
			qp->state = CNUAS_QP_STATE_RTR;
			if (attr_mask & IB_QP_DEST_QPN)
				qp->dest_qp_num = attr->dest_qp_num;
			if (attr_mask & IB_QP_AV) {
				const struct rdma_ah_attr *ah = &attr->ah_attr;
				const struct ib_global_route *grh = &ah->grh;

				qp->is_roce = (ah->type == RDMA_AH_ATTR_TYPE_ROCE);
				qp->sl = ah->sl;
				qp->sgid_index = grh->sgid_index;
				qp->hop_limit = grh->hop_limit;
				qp->traffic_class = grh->traffic_class;

				if (qp->is_roce) {
					memcpy(qp->dest_mac, ah->roce.dmac, ETH_ALEN);
					/* For RoCEv2 over IPv4 the GID is
					 * ::ffff:a.b.c.d.  Bytes 12..15 of
					 * the dgid hold the IPv4 in network
					 * order, so they ARE the __be32.
					 */
					memcpy(&qp->dest_ip, &grh->dgid.raw[12], 4);
					qp->dest_lid = 0;
				} else {
					qp->dest_lid = ah->ib.dlid;
					qp->dest_ip = 0;
					memset(qp->dest_mac, 0, ETH_ALEN);
				}
			}
			if (attr_mask & IB_QP_RQ_PSN) {
				/* Latch the expected starting inbound
				 * PSN.  Phase H2 uses this as a sanity
				 * check; Phase H3 will properly enforce
				 * PSN ordering with NAK.
				 */
				qp->expected_psn = attr->rq_psn & 0xffffff;
			}
			if (attr_mask & IB_QP_PATH_MTU) {
				/* IBA-encoded enum -> bytes.  Clamp to
				 * sane bounds so a wonky consumer can't
				 * point us at zero or beyond our wire
				 * frame budget.
				 */
				int b = ib_mtu_enum_to_int(attr->path_mtu);

				if (b >= 256 && b <= 4096)
					qp->path_mtu_bytes = (u32)b;
			}
			if (attr_mask & IB_QP_MIN_RNR_TIMER)
				qp->min_rnr_timer = attr->min_rnr_timer;
			if (attr_mask & IB_QP_QKEY)
				qp->qkey = attr->qkey;
			break;
		case IB_QPS_RTS:
			qp->state = CNUAS_QP_STATE_RTS;
			if (attr_mask & IB_QP_SQ_PSN)
				qp->next_psn = attr->sq_psn & 0xffffff;
			/* H3: latch retry parameters from the consumer. */
			if (attr_mask & IB_QP_TIMEOUT)
				qp->retry_timer_jiffies =
					cnuas_timeout_to_jiffies(attr->timeout);
			if (attr_mask & IB_QP_RETRY_CNT)
				qp->retry_cnt_remaining = attr->retry_cnt;
			if (attr_mask & IB_QP_RNR_RETRY)
				qp->rnr_retry_cnt_remaining = attr->rnr_retry;
			break;
		case IB_QPS_ERR:
			qp->state = CNUAS_QP_STATE_ERROR;
			/* H3: flush every outstanding WR as a flushed-
			 * error completion so the consumer sees them,
			 * matching IBA C9-114.
			 */
			cnuas_qp_flush_unacked(qp, IB_WC_WR_FLUSH_ERR);
			break;
		default:
			return -EINVAL;
		}
	}

	/* QKEY is settable in INIT/RTR/RTS state transitions (IBA
	 * 11.2.4 Table 64).  Handle it independent of state so any
	 * of the three modify_qp calls that carry IB_QP_QKEY land
	 * the value on qp->qkey for UD post_send / RX validation.
	 */
	if (attr_mask & IB_QP_QKEY)
		qp->qkey = attr->qkey;

	return 0;
}

static int cnuas_destroy_qp(struct ib_qp *ibqp, struct ib_udata *udata)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	struct cnuas_dev *dev = qp->dev;

	spin_lock(&dev->qp_lock);
	hlist_del_init_rcu(&qp->hash_node);
	spin_unlock(&dev->qp_lock);

	/* Wait for any in-flight RX notifier walks to finish before
	 * tearing down the recv ring.
	 */
	synchronize_rcu();

	/* cnuasnic-ud-mcast: drop any (qp, mgid) bindings before freeing
	 * the QP so a late RX fan-out can't follow a stale qp_num
	 * back into a freed slot.
	 */
	cnuas_mcast_sweep_qp(qp);

	/* H3: flush unacked WRs and shut down the retry timer.
	 * timer_shutdown_sync ensures no further callbacks can fire
	 * after this returns -- including ones already pending on
	 * another CPU.
	 */
	cnuas_qp_flush_unacked(qp, IB_WC_WR_FLUSH_ERR);
	timer_shutdown_sync(&qp->retry_timer);

	/*
	 * Release every MR reference the QP still holds: armed recv
	 * WQEs, an in-progress inbound message, and any in-flight
	 * READ/atomic landing slot.  Without this a consumer that
	 * destroys a QP with receives still posted leaks the umem pin
	 * or the dma-buf vmap behind them.
	 */
	if (qp->read_inflight) {
		u32 i;

		for (i = 0; i <= qp->read_inflight_mask; i++)
			if (qp->read_inflight[i].mr)
				cnuas_read_inflight_clear(&qp->read_inflight[i]);
	}
	cnuas_rx_msg_reset(qp);

	kfree(qp->read_inflight);
	qp->read_inflight = NULL;

	if (qp->recv_ring) {
		u32 i;

		for (i = 0; i < qp->recv_ring_size; i++)
			if (qp->recv_ring[i].mr)
				cnuas_recv_wqe_clear(&qp->recv_ring[i]);
	}

	kfree(qp->recv_ring);
	qp->recv_ring = NULL;
	qp->recv_ring_size = 0;

	return 0;
}

/*
 * Address Handle
 *
 * The kernel verbs core allocates the struct cnuas_ah backing
 * store for us (because we INIT_RDMA_OBJ_SIZE() it below).  We
 * just capture the destination L2/L3 state so .post_send on a UD
 * QP can format the right frame.  RC QPs latch the same state in
 * modify_qp(RTR); .create_ah is exercised by UD apps and some
 * RDMA-CM consumers.
 */
static int cnuas_create_ah(struct ib_ah *ibah,
			    struct rdma_ah_init_attr *init_attr,
			    struct ib_udata *udata)
{
	struct cnuas_ah *ah = to_cnuas_ah(ibah);
	const struct rdma_ah_attr *attr = init_attr->ah_attr;
	const struct ib_global_route *grh = &attr->grh;

	ah->ah_type = attr->type;
	ah->sl = attr->sl;
	ah->sgid_index = grh->sgid_index;
	ah->hop_limit = grh->hop_limit;
	ah->traffic_class = grh->traffic_class;

	switch (attr->type) {
	case RDMA_AH_ATTR_TYPE_ROCE:
		memcpy(ah->dmac, attr->roce.dmac, ETH_ALEN);
		memcpy(&ah->dest_ip, &grh->dgid.raw[12], 4);
		ah->dlid = 0;
		break;
	case RDMA_AH_ATTR_TYPE_IB:
		ah->dlid = attr->ib.dlid;
		ah->dest_ip = 0;
		memset(ah->dmac, 0, ETH_ALEN);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int cnuas_destroy_ah(struct ib_ah *ibah, u32 flags)
{
	return 0;
}

/*
 * RoCEv2 TX path
 *
 * Build a complete Ethernet frame:
 *
 *   [eth 14] [ipv4 20] [udp 8] [bth 12] [payload] [icrc 4]
 *
 * - ICRC is left as zeros for Phase H1; nothing on the receive
 *   side verifies it yet.  Phase H2 will compute it correctly.
 * - We push the frame through the underlying cnuas_net netdev's
 *   tx path via dev_queue_xmit() so the existing PCI MMIO doorbell
 *   stays the single source of truth for ordering and stats.
 */

static __be32 cnuas_select_src_ip(struct net_device *netdev)
{
	struct in_device *in_dev;
	struct in_ifaddr *ifa;
	__be32 src = 0;

	rcu_read_lock();
	in_dev = __in_dev_get_rcu(netdev);
	if (in_dev) {
		ifa = rcu_dereference(in_dev->ifa_list);
		if (ifa)
			src = ifa->ifa_local;
	}
	rcu_read_unlock();
	return src;
}

static u16 cnuas_udp_src_port(u32 src_qpn, u32 dest_qpn)
{
	/* IBA RoCEv2 Annex A17.4.5.2: source UDP port encodes flow
	 * entropy.  We hash the local + remote QPN, then force the
	 * port into the dynamic range [49152..65535] so any flow
	 * hash on the wire keeps multipath links spread out.
	 */
	u32 h = (src_qpn * 2654435761u) ^ dest_qpn;

	return (u16)(0xc000 | (h & 0x3fff));
}

static u8 cnuas_opcode_for_send_wr(const struct ib_send_wr *wr,
				    enum ib_qp_type qp_type);

/* ----- RC reliability infrastructure (Phase H3) -------------------- */

/*
 * Bump our cumulative ACK point and complete any unacked WRs whose
 * PSN is at or before @ack_psn.
 *
 * Called from:
 *   - cnuas_post_send (Phase H3.2): immediately after enqueue so
 *     completions still fire synchronously and no-ACK consumers
 *     (e.g. ibv_rc_pingpong against our own loopback) keep working.
 *   - cnuas_rocev2_rx ACK-frame handler (Phase H3.3): when an
 *     ACK comes back from the responder.
 *
 * @syndrome encodes whether this is a positive ACK or a NAK.  On
 * NAK we still drop the matching WRs from the queue but generate
 * an error completion instead of IB_WC_SUCCESS.
 */
static void cnuas_qp_absorb_ack(struct cnuas_qp *qp, u32 ack_psn,
				 u8 syndrome)
{
	LIST_HEAD(to_complete);
	struct cnuas_unacked_wr *u, *tmp;
	unsigned long flags;
	bool nak;

	nak = (syndrome & CNUAS_AETH_CODE_MASK) == CNUAS_AETH_CODE_NAK;

	spin_lock_irqsave(&qp->unacked_lock, flags);
	list_for_each_entry_safe(u, tmp, &qp->unacked_list, list) {
		/*
		 * 24-bit signed comparison so PSN wraparound is
		 * handled correctly: ack_psn - u->psn >= 0 modulo 2^24.
		 */
		s32 delta = (s32)((ack_psn - u->psn) << 8) >> 8;

		if (delta < 0)
			break;
		list_move_tail(&u->list, &to_complete);
		qp->unacked_count--;
		/* in_flight_wrs counts CONSUMER WRs (one per
		 * signaled entry, since multi-packet WRs only mark
		 * their LAST fragment signaled).  Decrement under
		 * the same lock that protects unacked_list to
		 * avoid a race with the post_send check.
		 */
		if (u->signaled && qp->in_flight_wrs > 0)
			qp->in_flight_wrs--;
		qp->last_acked_psn = u->psn;
	}
	if (!nak && !list_empty(&to_complete)) {
		/* IBA C9-149: a successful ACK resets the requester's
		 * retry counter.  Without this the budget decays
		 * monotonically and any sustained workload eventually
		 * trips IB_WC_RETRY_EXC_ERR even on a perfectly
		 * healthy link.
		 */
		qp->retry_cnt_remaining = CNUAS_DEFAULT_RETRY_CNT;
		qp->rnr_retry_cnt_remaining = CNUAS_DEFAULT_RNR_RETRY;
	}
	if (list_empty(&qp->unacked_list))
		timer_delete(&qp->retry_timer);
	spin_unlock_irqrestore(&qp->unacked_lock, flags);

	list_for_each_entry_safe(u, tmp, &to_complete, list) {
		enum ib_wc_status status = nak ? IB_WC_REM_OP_ERR :
					        IB_WC_SUCCESS;
		/* Honor IB_SEND_SIGNALED / QP sq_sig_all: only emit
		 * a CQE for WRs the consumer actually wants
		 * completed.  Unsignaled WRs free their tracking
		 * node silently -- the SQ ring slot is "free" the
		 * moment the WR is reliably delivered (ACK absorbed).
		 *
		 * This is what perftest's --cq-mod path needs:
		 * ib_write_bw / ib_send_bw post 100 unsignaled WRs
		 * for every 1 signaled WR; if we emit CQEs for all
		 * 100 we overflow the consumer's CQ ring (sized for
		 * cq-mod batches, not raw WR count).
		 *
		 * The signaled flag is also our marker for "this
		 * fragment is the LAST of a multi-packet WR": only
		 * the LAST fragment carries signaled=true (set in
		 * post_send), so we decrement in_flight_wrs exactly
		 * once per consumer WR even when nfrags > 1.
		 */
		if (u->signaled || status != IB_WC_SUCCESS) {
			cnuas_cq_add_entry(qp->send_cq, qp->qp_num,
					    u->wr_id, u->byte_len,
					    status, u->wc_opcode);
		}
		list_del(&u->list);
		if (u->tx_skb_template)
			kfree_skb(u->tx_skb_template);
		kfree(u);
	}
}

/*
 * Enqueue a freshly-built TX skb onto the per-QP unacked list and
 * clone it so the retransmit timer can re-emit it without touching
 * the application's umem (which may have been freed or remapped
 * between the original send and a retry).  Caller still owns @skb
 * and must dev_queue_xmit() it afterwards.
 *
 * Returns 0 on success, -ENOMEM on either the kmalloc for the
 * tracking node or the skb_clone failure.  Send-window overflow
 * (queue full) is checked separately in the caller.
 */
static int cnuas_qp_enqueue_unacked(struct cnuas_qp *qp,
				     u32 psn, u64 wr_id, u32 byte_len,
				     enum ib_wc_opcode wc_opcode,
				     bool signaled,
				     struct sk_buff *skb)
{
	struct cnuas_unacked_wr *u;
	unsigned long flags;

	u = kmalloc(sizeof(*u), GFP_ATOMIC);
	if (!u)
		return -ENOMEM;

	u->psn = psn & 0xffffff;
	u->wr_id = wr_id;
	u->byte_len = byte_len;
	u->wc_opcode = wc_opcode;
	u->signaled = signaled;
	u->tx_skb_template = skb_clone(skb, GFP_ATOMIC);
	if (!u->tx_skb_template) {
		kfree(u);
		return -ENOMEM;
	}

	spin_lock_irqsave(&qp->unacked_lock, flags);
	list_add_tail(&u->list, &qp->unacked_list);
	qp->unacked_count++;
	if (signaled)
		qp->in_flight_wrs++;
	/*
	 * (Re-)arm the retry timer.  mod_timer is idempotent; if it
	 * was already armed we just bump the deadline, matching the
	 * IBA "ACK reset on activity" requirement.
	 */
	mod_timer(&qp->retry_timer, jiffies + qp->retry_timer_jiffies);
	spin_unlock_irqrestore(&qp->unacked_lock, flags);
	return 0;
}

/*
 * RTO callback.  Walks the unacked list and re-emits each frame.
 * Decrements the retry budget; on exhaustion flushes the queue as
 * error completions and transitions the QP to ERROR.
 *
 * Currently unused in Phase H3.2 because cnuas_post_send drains
 * its own enqueue with a synthetic ACK -- the timer is wired up so
 * Phase H3.3 just has to stop calling absorb_ack synchronously and
 * the retry path comes alive.
 */
static void cnuas_qp_retransmit_timer_fn(struct timer_list *t)
{
	struct cnuas_qp *qp = timer_container_of(qp, t, retry_timer);
	struct cnuas_unacked_wr *u;
	unsigned long flags;
	bool exhausted = false;

	spin_lock_irqsave(&qp->unacked_lock, flags);
	if (qp->retry_cnt_remaining == 0) {
		exhausted = true;
	} else {
		qp->retry_cnt_remaining--;
		/* Re-emit a clone of each tracked skb. */
		list_for_each_entry(u, &qp->unacked_list, list) {
			struct sk_buff *skb;

			if (!u->tx_skb_template)
				continue;
			skb = skb_clone(u->tx_skb_template, GFP_ATOMIC);
			if (!skb)
				continue;
			dev_queue_xmit(skb);
		}
		mod_timer(&qp->retry_timer,
			  jiffies + qp->retry_timer_jiffies);
	}
	spin_unlock_irqrestore(&qp->unacked_lock, flags);

	if (exhausted) {
		LIST_HEAD(to_complete);
		struct cnuas_unacked_wr *tmp;

		spin_lock_irqsave(&qp->unacked_lock, flags);
		list_splice_init(&qp->unacked_list, &to_complete);
		qp->unacked_count = 0;
		qp->in_flight_wrs = 0;
		qp->state = CNUAS_QP_STATE_ERROR;
		spin_unlock_irqrestore(&qp->unacked_lock, flags);

		list_for_each_entry_safe(u, tmp, &to_complete, list) {
			if (u->signaled)
				cnuas_cq_add_entry(qp->send_cq, qp->qp_num,
						    u->wr_id, u->byte_len,
						    IB_WC_RETRY_EXC_ERR,
						    u->wc_opcode);
			list_del(&u->list);
			if (u->tx_skb_template)
				kfree_skb(u->tx_skb_template);
			kfree(u);
		}
	}
}

/*
 * Drain all unacked WRs as error completions (called from
 * destroy_qp and from modify_qp(ERR) transitions).
 */
static void cnuas_qp_flush_unacked(struct cnuas_qp *qp,
				    enum ib_wc_status status)
{
	LIST_HEAD(to_complete);
	struct cnuas_unacked_wr *u, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&qp->unacked_lock, flags);
	list_splice_init(&qp->unacked_list, &to_complete);
	qp->unacked_count = 0;
	qp->in_flight_wrs = 0;
	timer_delete(&qp->retry_timer);
	spin_unlock_irqrestore(&qp->unacked_lock, flags);

	list_for_each_entry_safe(u, tmp, &to_complete, list) {
		if (u->signaled)
			cnuas_cq_add_entry(qp->send_cq, qp->qp_num,
					    u->wr_id, u->byte_len,
					    status, u->wc_opcode);
		list_del(&u->list);
		if (u->tx_skb_template)
			kfree_skb(u->tx_skb_template);
		kfree(u);
	}
}

/* IBA-encoded retry-timeout exponent -> jiffies.
 *
 *   timeout = 0..31; the wire-level RTO is 4.096 us * 2^timeout.
 *   We clamp to [10 ms .. 1 s] -- emulated link doesn't need sub-ms
 *   retransmits, and we don't want a single timer fault to hang a
 *   workload forever.
 */
static unsigned long cnuas_timeout_to_jiffies(u8 timeout)
{
	u64 us = 4096ULL << min_t(u8, timeout, 31);

	/* 4.096us << 31 overflows; clamp.  Convert to ms first to
	 * avoid jiffies overflow on slow HZ.
	 */
	if (us > 1000ULL * 1000ULL)
		us = 1000ULL * 1000ULL;
	if (us < 10ULL * 1000ULL)
		us = 10ULL * 1000ULL;
	return usecs_to_jiffies(us);
}

/*
 * Copy [sge_offset, sge_offset+chunk_len) out of the consumer's
 * concatenated SGE list into @dst.
 *
 * Shared by the RoCEv2 and native-IB frame builders: the SGE walk is
 * fabric-independent, and having exactly one copy of it means a peer
 * MR behaves identically on both.  Each SGE resolves to a referenced
 * MR, is bounds-checked against that MR, and moves through
 * cnuas_mr_read(), so host-page and dma-buf backings are equally
 * valid sources.
 */
static int cnuas_copy_sge_slice(struct cnuas_qp *qp,
				 const struct ib_send_wr *wr,
				 u32 sge_offset, u32 chunk_len,
				 u8 *dst)
{
	u32 cursor = 0;
	u32 remaining = chunk_len;
	int i;

	for (i = 0; i < wr->num_sge && remaining > 0; i++) {
		const struct ib_sge *sge = &wr->sg_list[i];
		struct cnuas_mr *mr;
		u32 sge_end = cursor + sge->length;
		u32 copy_from, copy_len;
		u64 mr_off;
		int rc;

		if (sge_end <= sge_offset) {
			/* SGE entirely before the slice. */
			cursor = sge_end;
			continue;
		}
		if (cursor >= sge_offset + chunk_len)
			break;

		/* Determine the [start, end) slice within THIS sge. */
		copy_from = (cursor < sge_offset) ? (sge_offset - cursor) : 0;
		copy_len = sge->length - copy_from;
		if (copy_len > remaining)
			copy_len = remaining;

		mr = cnuas_mr_get_by_lkey(qp->dev, sge->lkey);
		if (!mr)
			return -EINVAL;

		rc = cnuas_mr_offset(mr, sge->addr, sge->length, &mr_off);
		if (!rc)
			rc = cnuas_mr_read(mr, mr_off + copy_from, dst,
					    copy_len);
		cnuas_mr_put(mr);
		if (rc)
			return rc == -EIO ? -EIO : -EINVAL;

		dst += copy_len;
		remaining -= copy_len;
		cursor = sge_end;
	}

	if (remaining != 0) {
		/* SGE list shorter than the requested slice.  The caller
		 * sizes its fragment loop off the SGE total, so this
		 * only fires on a malformed WR. */
		return -EINVAL;
	}
	return 0;
}

/*
 * Build a single RoCEv2 frame.
 *
 * Phase H5 (multi-packet) refactor: this function emits exactly one
 * BTH-bearing frame at a specific @psn carrying @chunk_len bytes
 * sliced out of the consumer's SGE list starting at @sge_offset.
 * Fragmentation is the caller's responsibility (see cnuas_post_send,
 * which loops over fragments until the WR is fully scheduled).
 *
 * Frame shape:
 *
 *   [eth] [ip4] [udp] [bth] [reth?] [payload] [icrc]
 *
 * @opcode      RC opcode for this fragment (FIRST/MIDDLE/LAST/ONLY).
 * @psn         24-bit PSN to stamp into BTH.
 * @include_reth For WRITE this is true ONLY on FIRST/ONLY (per IBA);
 *               for READ_REQ it's always true and the caller passes
 *               @chunk_len = 0 since READ_REQ has no payload.
 * @reth_addr/rkey/length used only when include_reth is true.
 * @sge_offset  How far into the concatenated SGE data the slice starts.
 * @chunk_len   Bytes of payload to copy from the SGEs into this frame.
 * @set_ackreq  IBA C9-149 mode: ACK request flag on this BTH.  Set
 *              true on LAST/ONLY and on every solicited-event WR;
 *              cleared on FIRST/MIDDLE to spare the responder one ACK
 *              per non-final fragment (it still tracks expected_psn
 *              and will NAK gaps).
 */
static int cnuas_build_rocev2_skb(struct cnuas_qp *qp,
				   struct cnuas_adapter *adapter,
				   const struct ib_send_wr *wr,
				   u8 opcode, u32 psn,
				   bool include_reth,
				   u64 reth_addr, u32 reth_rkey,
				   u32 reth_length,
				   u32 sge_offset, u32 chunk_len,
				   bool set_ackreq,
				   struct sk_buff **out_skb)
{
	struct net_device *netdev = adapter->netdev;
	struct sk_buff *skb;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *udph;
	struct cnuas_bth *bth;
	struct cnuas_reth *reth = NULL;
	u8 *payload;
	u8 *icrc;
	u32 reth_len = include_reth ? CNUAS_RETH_LEN : 0;
	u32 frame_len;
	__be32 src_ip;
	int ret;

	if (chunk_len + reth_len + ETH_HLEN + sizeof(*iph) +
	    sizeof(*udph) + CNUAS_BTH_LEN + CNUAS_ICRC_LEN >
	    CNUAS_MAX_FRAME)
		return -EMSGSIZE;

	src_ip = cnuas_select_src_ip(netdev);
	if (!src_ip)
		return -EADDRNOTAVAIL;

	frame_len = ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
		    CNUAS_BTH_LEN + reth_len + chunk_len +
		    CNUAS_ICRC_LEN;

	skb = netdev_alloc_skb(netdev, frame_len + NET_IP_ALIGN);
	if (!skb)
		return -ENOMEM;

	skb_reserve(skb, NET_IP_ALIGN);
	skb->dev = netdev;
	skb->protocol = htons(ETH_P_IP);

	/* L2 */
	eth = skb_put(skb, ETH_HLEN);
	memcpy(eth->h_dest, qp->dest_mac, ETH_ALEN);
	memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);

	/* L3 */
	iph = skb_put(skb, sizeof(*iph));
	memset(iph, 0, sizeof(*iph));
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = qp->traffic_class;
	iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
			     CNUAS_BTH_LEN + reth_len + chunk_len +
			     CNUAS_ICRC_LEN);
	iph->id = 0;
	iph->frag_off = htons(IP_DF);
	iph->ttl = qp->hop_limit ?: 64;
	iph->protocol = IPPROTO_UDP;
	iph->saddr = src_ip;
	iph->daddr = qp->dest_ip;
	iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

	/* L4 */
	udph = skb_put(skb, sizeof(*udph));
	udph->source = htons(cnuas_udp_src_port(qp->qp_num, qp->dest_qp_num));
	udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
	udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN + reth_len +
			  chunk_len + CNUAS_ICRC_LEN);
	udph->check = 0;	/* UDP-zero per RoCEv2 Annex; switch
				 * does not validate.
				 */

	/* BTH */
	bth = skb_put(skb, CNUAS_BTH_LEN);
	cnuas_bth_init(bth);
	bth->opcode = opcode;
	cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
	cnuas_bth_set_psn(bth, psn);
	if (qp->qp_type == IB_QPT_RC)
		cnuas_bth_set_ackreq(bth, set_ackreq);

	/* RETH: for WRITE only on FIRST/ONLY; for READ_REQ always. */
	if (include_reth) {
		reth = skb_put(skb, CNUAS_RETH_LEN);
		cnuas_reth_set(reth, reth_addr, reth_rkey, reth_length);
	}

	if (chunk_len == 0)
		goto fill_icrc;

	/* Copy [sge_offset, sge_offset+chunk_len) from the consumer's
	 * concatenated SGE list into the payload area.
	 */
	payload = skb_put(skb, chunk_len);
	ret = cnuas_copy_sge_slice(qp, wr, sge_offset, chunk_len, payload);
	if (ret) {
		kfree_skb(skb);
		return ret;
	}

fill_icrc:
	/* ICRC -- stubbed as zeros for now; Phase H5b (cnuasnic-icrc)
	 * will compute it per IBA C9-78 if any consumer starts
	 * verifying it.
	 */
	icrc = skb_put(skb, CNUAS_ICRC_LEN);
	memset(icrc, 0, CNUAS_ICRC_LEN);
	cnuas_finalize_icrc(skb);

	*out_skb = skb;
	return 0;
}

/*
 * Build a single native-IB frame (Phase I3 of cnuasnic-ib).
 *
 * RoCEv2 wraps BTH in [eth][ip4][udp]; native IB wraps it in [LRH]
 * (and optionally [GRH] when crossing subnets, which our v1 path
 * does not).  The transport-level bytes -- BTH, RETH, payload,
 * ICRC -- are bit-for-bit identical between the two fabrics, so
 * this function reuses the existing accessors and only the
 * outer framing is different.
 *
 * Frame shape:
 *
 *   [LRH 8] [BTH 12] [RETH? 16] [payload] [ICRC 4] [VCRC 2]
 *
 * LRH.pktlen is in 4-byte words, measured from the start of the
 * LRH to the end of the frame **excluding** the trailing 2-byte
 * VCRC.  Frame length must always be a multiple of 4 because
 * BTH/RETH/ICRC are all multiples of 4 and the BTH PadCnt field
 * pads the payload to 32-bit alignment (we set PadCnt accordingly).
 *
 * The skb is NOT pushed onto a netdev here -- I3 is just the
 * builder.  I4 wires it through the QEMU vNIC + switch IB
 * pipeline.  In I3 the function is exercised only by the init-
 * time selftest (which verifies byte-exact wire format).
 */
static int cnuas_build_ib_skb(struct cnuas_qp *qp,
			       struct net_device *netdev,
			       const struct ib_send_wr *wr,
			       u8 opcode, u32 psn,
			       bool include_reth,
			       u64 reth_addr, u32 reth_rkey,
			       u32 reth_length,
			       u32 sge_offset, u32 chunk_len,
			       bool set_ackreq,
			       struct sk_buff **out_skb)
{
	struct sk_buff *skb;
	struct cnuas_lrh *lrh;
	struct cnuas_bth *bth;
	struct cnuas_reth *reth = NULL;
	u8 *payload;
	u8 *icrc;
	u8 *vcrc;
	u32 reth_len = include_reth ? CNUAS_RETH_LEN : 0;
	u32 frame_len_no_vcrc;	/* what LRH.pktlen covers */
	u32 frame_len;		/* including trailing VCRC */
	u8 pad_cnt;
	u32 padded_chunk;

	/*
	 * Pad payload up to 4-byte alignment so the wire frame is a
	 * whole number of 32-bit words (LRH.pktlen requirement).
	 * BTH.PadCnt records how many bytes were appended so the
	 * receiver knows where the real payload ends.
	 */
	pad_cnt = (4 - (chunk_len & 0x3)) & 0x3;
	padded_chunk = chunk_len + pad_cnt;

	frame_len_no_vcrc = CNUAS_LRH_LEN + CNUAS_BTH_LEN + reth_len
			  + padded_chunk + CNUAS_ICRC_LEN;
	frame_len = frame_len_no_vcrc + CNUAS_VCRC_LEN;

	if (frame_len > CNUAS_MAX_FRAME)
		return -EMSGSIZE;
	if ((frame_len_no_vcrc & 0x3) != 0)
		return -EINVAL;	/* defensive: pad math wrong */

	skb = netdev_alloc_skb(netdev, frame_len + NET_IP_ALIGN);
	if (!skb)
		return -ENOMEM;

	skb_reserve(skb, NET_IP_ALIGN);
	skb->dev = netdev;

	/*
	 * LRH.  VL=0 (only VL15 management traffic uses non-zero),
	 * SL = qp->sl, LNH=BTH (no GRH; single-subnet datapath).
	 * pktlen is the full frame length excluding VCRC, expressed
	 * in 4-byte words.
	 */
	lrh = skb_put(skb, CNUAS_LRH_LEN);
	cnuas_lrh_init(lrh, /*vl=*/0, qp->sl, CNUAS_LNH_BTH,
			qp->dest_lid, qp->dev->lid,
			frame_len_no_vcrc / 4);

	/* BTH -- byte-for-byte identical to the RoCEv2 path. */
	bth = skb_put(skb, CNUAS_BTH_LEN);
	cnuas_bth_init(bth);
	bth->opcode = opcode;
	cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
	cnuas_bth_set_psn(bth, psn);
	cnuas_bth_set_padcnt(bth, pad_cnt);
	if (qp->qp_type == IB_QPT_RC)
		cnuas_bth_set_ackreq(bth, set_ackreq);

	/* RETH: for WRITE only on FIRST/ONLY; for READ_REQ always. */
	if (include_reth) {
		reth = skb_put(skb, CNUAS_RETH_LEN);
		cnuas_reth_set(reth, reth_addr, reth_rkey, reth_length);
	}

	if (chunk_len == 0)
		goto fill_padding_and_crc;

	/*
	 * Copy [sge_offset, sge_offset+chunk_len) from the consumer's
	 * concatenated SGE list into the payload area, through the
	 * same fabric-independent helper the RoCEv2 builder uses.
	 */
	payload = skb_put(skb, chunk_len);
	{
		int rc = cnuas_copy_sge_slice(qp, wr, sge_offset, chunk_len,
					       payload);

		if (rc) {
			kfree_skb(skb);
			return rc;
		}
	}

fill_padding_and_crc:
	/* Append PadCnt zero bytes so the frame ends on a 4-byte
	 * boundary.  cnuas_bth_set_padcnt() already encoded the
	 * count into the BTH header above.
	 */
	if (pad_cnt) {
		u8 *pad = skb_put(skb, pad_cnt);

		memset(pad, 0, pad_cnt);
	}

	/*
	 * ICRC -- 4 bytes covering the invariant header set per IBA
	 * C9-78.  Native-IB ICRC masks differ from RoCEv2 ICRC
	 * (LRH replaces ETH/IP/UDP in the mask set; spec C9-78
	 * gives the per-field masking rules).  We stub as zeros for
	 * now -- the existing RoCEv2-side cnuas_validate_icrc
	 * accepts icrc==0 as legacy-compat, so the RX path will
	 * accept these frames once I4/I6 wire them; computing the
	 * real native-IB ICRC is a follow-up once the gate proves
	 * the framing.
	 */
	icrc = skb_put(skb, CNUAS_ICRC_LEN);
	memset(icrc, 0, CNUAS_ICRC_LEN);

	/*
	 * VCRC -- 2 bytes covering the whole frame including LRH.
	 * Switches recompute it on egress in real IB hardware because
	 * the LRH may have been rewritten; our switch is a no-op for
	 * LRH so the sender's VCRC is what the receiver sees.  Stub
	 * zero for now (same reasoning as ICRC).
	 */
	vcrc = skb_put(skb, CNUAS_VCRC_LEN);
	memset(vcrc, 0, CNUAS_VCRC_LEN);

	*out_skb = skb;
	return 0;
}

/*
 * Link-layer-aware TX dispatcher (Phase I4 of cnuasnic-ib).
 *
 * Picks RoCEv2 or native-IB framing based on the configured link
 * layer for the QP's port.  Both builders produce a single skb
 * carrying one BTH-bearing frame at a specific PSN; the caller
 * (post_send) is unchanged and treats the resulting skb the same
 * way regardless of framing -- the QEMU vNIC just send()s it on
 * the SEQPACKET socket and the switch's classify_frame() in
 * AUTO mode detects LRH vs Ethernet at the first byte.
 *
 * Port resolution: ports are 1-indexed in IBA.  QPs don't carry a
 * port number directly in our struct (we only have one port per
 * device today), so we hard-code port 1; the hybrid-mode work in
 * I8 will plumb per-QP port numbers if it lands.
 */
static int cnuas_build_skb(struct cnuas_qp *qp,
			    struct cnuas_adapter *adapter,
			    const struct ib_send_wr *wr,
			    u8 opcode, u32 psn,
			    bool include_reth,
			    u64 reth_addr, u32 reth_rkey,
			    u32 reth_length,
			    u32 sge_offset, u32 chunk_len,
			    bool set_ackreq,
			    struct sk_buff **out_skb)
{
	enum rdma_link_layer ll = cnuas_port_link_layer(1);

	if (ll == IB_LINK_LAYER_INFINIBAND)
		return cnuas_build_ib_skb(qp, adapter->netdev, wr,
					   opcode, psn,
					   include_reth,
					   reth_addr, reth_rkey,
					   reth_length,
					   sge_offset, chunk_len,
					   set_ackreq, out_skb);

	return cnuas_build_rocev2_skb(qp, adapter, wr, opcode, psn,
				       include_reth, reth_addr, reth_rkey,
				       reth_length, sge_offset, chunk_len,
				       set_ackreq, out_skb);
}

static u8 cnuas_opcode_for_send_wr(const struct ib_send_wr *wr,
				    enum ib_qp_type qp_type)
{
	bool with_imm = wr->opcode == IB_WR_SEND_WITH_IMM;

	switch (qp_type) {
	case IB_QPT_RC:
		switch (wr->opcode) {
		case IB_WR_SEND:
		case IB_WR_SEND_WITH_IMM:
			return with_imm ? CNUAS_OP_RC_SEND_ONLY_IMM
					: CNUAS_OP_RC_SEND_ONLY;
		case IB_WR_RDMA_WRITE:
		case IB_WR_RDMA_WRITE_WITH_IMM:
			return (wr->opcode == IB_WR_RDMA_WRITE_WITH_IMM)
				? CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM
				: CNUAS_OP_RC_RDMA_WRITE_ONLY;
		case IB_WR_RDMA_READ:
			return CNUAS_OP_RC_RDMA_READ_REQ;
		case IB_WR_ATOMIC_CMP_AND_SWP:
			return CNUAS_OP_RC_CMP_AND_SWAP;
		case IB_WR_ATOMIC_FETCH_AND_ADD:
			return CNUAS_OP_RC_FETCH_AND_ADD;
		default:
			return 0xff;
		}
	case IB_QPT_UD:
	case IB_QPT_SMI:
	case IB_QPT_GSI:
		return with_imm ? CNUAS_OP_UD_SEND_ONLY_IMM
				: CNUAS_OP_UD_SEND_ONLY;
	default:
		return 0xff;
	}
}

/*
 * Build an ACK/NAK frame and push it onto the wire.
 *
 * Wire layout: same as a data frame minus payload, plus AETH
 * after BTH:
 *
 *   [eth 14] [ipv4 20] [udp 8] [bth 12] [aeth 4] [icrc 4]
 *
 * @ack_psn  -- the PSN this frame is acknowledging (cumulative).
 *              Carried in BTH.psn so the requester can match it
 *              against its unacked list.
 * @syndrome -- pre-baked AETH syndrome byte
 *              (CNUAS_AETH_ACK_OK / _NAK_OUT_OF_SEQ / _RNR / etc).
 *
 * Sends in a single shot; no retransmit tracking for ACKs (they
 * are stateless -- a lost ACK just delays the requester until its
 * RTO fires, at which point we'll generate another ACK in
 * response to the retransmission).
 */
static int cnuas_send_ack(struct cnuas_qp *qp, u32 ack_psn, u8 syndrome)
{
	struct cnuas_adapter *adapter;
	struct net_device *netdev;
	struct sk_buff *skb;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *udph;
	struct cnuas_bth *bth;
	struct cnuas_aeth *aeth;
	u8 *icrc;
	u32 frame_len;
	__be32 src_ip;
	int ret;

	adapter = cnuas_net_get_primary_adapter();
	if (!adapter)
		return -ENETDOWN;
	netdev = adapter->netdev;
	if (!netif_running(netdev))
		return -ENETDOWN;

	src_ip = cnuas_select_src_ip(netdev);
	if (!src_ip)
		return -EADDRNOTAVAIL;

	frame_len = ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
		    CNUAS_BTH_LEN + CNUAS_AETH_LEN + CNUAS_ICRC_LEN;

	skb = netdev_alloc_skb(netdev, frame_len + NET_IP_ALIGN);
	if (!skb)
		return -ENOMEM;

	skb_reserve(skb, NET_IP_ALIGN);
	skb->dev = netdev;
	skb->protocol = htons(ETH_P_IP);

	eth = skb_put(skb, ETH_HLEN);
	memcpy(eth->h_dest, qp->dest_mac, ETH_ALEN);
	memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);

	iph = skb_put(skb, sizeof(*iph));
	memset(iph, 0, sizeof(*iph));
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = qp->traffic_class;
	iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
			     CNUAS_BTH_LEN + CNUAS_AETH_LEN +
			     CNUAS_ICRC_LEN);
	iph->id = 0;
	iph->frag_off = htons(IP_DF);
	iph->ttl = qp->hop_limit ?: 64;
	iph->protocol = IPPROTO_UDP;
	iph->saddr = src_ip;
	iph->daddr = qp->dest_ip;
	iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

	udph = skb_put(skb, sizeof(*udph));
	udph->source = htons(cnuas_udp_src_port(qp->qp_num,
						 qp->dest_qp_num));
	udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
	udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN +
			  CNUAS_AETH_LEN + CNUAS_ICRC_LEN);
	udph->check = 0;

	bth = skb_put(skb, CNUAS_BTH_LEN);
	cnuas_bth_init(bth);
	bth->opcode = CNUAS_OP_RC_ACK;
	cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
	cnuas_bth_set_psn(bth, ack_psn);
	/* Bare ACK never asks for an ACK in return. */
	cnuas_bth_set_ackreq(bth, false);

	aeth = skb_put(skb, CNUAS_AETH_LEN);
	cnuas_aeth_init(aeth);
	cnuas_aeth_set_syndrome(aeth, syndrome);
	cnuas_aeth_set_msn(aeth, ack_psn);

	icrc = skb_put(skb, CNUAS_ICRC_LEN);
	memset(icrc, 0, CNUAS_ICRC_LEN);
	cnuas_finalize_icrc(skb);

	ret = dev_queue_xmit(skb);
	return ret < 0 ? ret : 0;
}

/*
 * Requester-side: register an outstanding RDMA READ.  Called from
 * post_send when we emit a READ_REQ; matched by
 * cnuas_rx_handle_read_resp when the responder's data stream
 * arrives.
 *
 * The local SGE describes the landing buffer.  The slot takes a
 * reference on the MR and keeps it until the READ retires, so a
 * consumer that deregisters mid-flight cannot pull the landing
 * buffer out from under the response stream.  Landing bytes are a
 * local write, so the MR has to have been registered with
 * IB_ACCESS_LOCAL_WRITE.
 */
static int cnuas_register_read_inflight(struct cnuas_qp *qp,
					 const struct ib_send_wr *wr,
					 u32 psn)
{
	const struct ib_sge *sge;
	struct cnuas_mr *mr;
	struct cnuas_read_inflight *slot;
	unsigned long flags;
	u64 mr_off;
	u32 idx;
	int rc;

	if (!wr->num_sge)
		return -EINVAL;
	sge = &wr->sg_list[0];
	mr = cnuas_mr_get_by_lkey(qp->dev, sge->lkey);
	if (!mr)
		return -EINVAL;
	if (!cnuas_mr_allows(mr, IB_ACCESS_LOCAL_WRITE)) {
		cnuas_mr_put(mr);
		return -EACCES;
	}
	rc = cnuas_mr_offset(mr, sge->addr, sge->length, &mr_off);
	if (rc) {
		cnuas_mr_put(mr);
		return -EINVAL;
	}

	idx = psn & qp->read_inflight_mask;
	spin_lock_irqsave(&qp->read_inflight_lock, flags);
	slot = &qp->read_inflight[idx];
	if (slot->valid) {
		spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
		cnuas_mr_put(mr);
		return -EBUSY;	/* slot collision -- caller throttles */
	}
	slot->valid = true;
	slot->kind = CNUAS_INFLIGHT_READ;
	slot->psn = psn & 0xffffff;
	slot->wr_id = wr->wr_id;
	slot->mr = mr;		/* reference transferred to the slot */
	slot->mr_offset = mr_off;
	slot->length = sge->length;
	slot->received = 0;
	spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
	return 0;
}

/*
 * Requester-side: register an outstanding RC atomic op.  Same
 * slot table as RDMA READ since the requester-side state is
 * identical (one pending request, response delivers into the
 * local SGE).  The atomic ack carries an 8-byte AtomicAckETH
 * holding the pre-image (the value at the target VA BEFORE the
 * op took effect).  Per IBA C9-104, both CMP_SWAP and FETCH_ADD
 * write the pre-image into the requester's local memory.
 */
static int cnuas_register_atomic_inflight(struct cnuas_qp *qp,
					   const struct ib_send_wr *wr,
					   u32 psn, u8 kind)
{
	const struct ib_sge *sge;
	struct cnuas_mr *mr;
	struct cnuas_read_inflight *slot;
	unsigned long flags;
	u64 mr_off;
	u32 idx;
	int rc;

	if (!wr->num_sge)
		return -EINVAL;
	sge = &wr->sg_list[0];
	if (sge->length < sizeof(u64))
		return -EINVAL;     /* atomic pre-image is exactly 8 bytes */
	mr = cnuas_mr_get_by_lkey(qp->dev, sge->lkey);
	if (!mr)
		return -EINVAL;
	if (!cnuas_mr_allows(mr, IB_ACCESS_LOCAL_WRITE)) {
		cnuas_mr_put(mr);
		return -EACCES;
	}
	rc = cnuas_mr_offset(mr, sge->addr, sizeof(u64), &mr_off);
	if (rc) {
		cnuas_mr_put(mr);
		return -EINVAL;
	}

	idx = psn & qp->read_inflight_mask;
	spin_lock_irqsave(&qp->read_inflight_lock, flags);
	slot = &qp->read_inflight[idx];
	if (slot->valid) {
		spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
		cnuas_mr_put(mr);
		return -EBUSY;
	}
	slot->valid = true;
	slot->kind = kind;
	slot->psn = psn & 0xffffff;
	slot->wr_id = wr->wr_id;
	slot->mr = mr;		/* reference transferred to the slot */
	slot->mr_offset = mr_off;
	slot->length = sizeof(u64);     /* atomic pre-image */
	slot->received = 0;
	spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
	return 0;
}

/*
 * Undo a cnuas_register_read_inflight / cnuas_register_atomic_inflight
 * that a later step in post_send failed after.
 *
 * The slot owns a counted MR reference and will never be retired by a
 * response, because the request it describes was never put on the
 * unacked list and so is never transmitted or retransmitted. Leaving
 * it armed would pin the MR (and, for a peer MR, the exporter's
 * dma-buf and BAR mapping) until the QP is destroyed, and would make
 * the next request that hashes to the same PSN slot fail with -EBUSY.
 */
static void cnuas_cancel_inflight(struct cnuas_qp *qp, u32 psn)
{
	struct cnuas_read_inflight *slot;
	unsigned long flags;

	spin_lock_irqsave(&qp->read_inflight_lock, flags);
	slot = &qp->read_inflight[psn & qp->read_inflight_mask];
	if (slot->valid && slot->psn == (psn & 0xffffff))
		cnuas_read_inflight_clear(slot);
	spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
}

/*
 * Responder side: build and emit a READ_RESP frame carrying a
 * slice of our local MR.
 *
 * @opcode is one of READ_RESP_FIRST / MIDDLE / LAST / ONLY.
 * @resp_psn is the PSN to stamp into BTH; for a multi-packet
 *   response IBA requires consecutive PSNs starting at the
 *   READ_REQ's PSN.
 */
static int cnuas_send_read_resp(struct cnuas_qp *qp,
				 u8 opcode, u32 resp_psn,
				 const struct cnuas_mr *mr, u64 mr_offset,
				 size_t chunk_len)
{
	struct cnuas_adapter *adapter;
	struct net_device *netdev;
	struct sk_buff *skb;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *udph;
	struct cnuas_bth *bth;
	u8 *payload;
	u8 *icrc;
	u32 frame_len;
	__be32 src_ip;
	int rc;
	int ret;

	adapter = cnuas_net_get_primary_adapter();
	if (!adapter)
		return -ENETDOWN;
	netdev = adapter->netdev;
	if (!netif_running(netdev))
		return -ENETDOWN;

	if (chunk_len + ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
	    CNUAS_BTH_LEN + CNUAS_ICRC_LEN > CNUAS_MAX_FRAME)
		return -EMSGSIZE;

	src_ip = cnuas_select_src_ip(netdev);
	if (!src_ip)
		return -EADDRNOTAVAIL;

	frame_len = ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
		    CNUAS_BTH_LEN + chunk_len + CNUAS_ICRC_LEN;

	skb = netdev_alloc_skb(netdev, frame_len + NET_IP_ALIGN);
	if (!skb)
		return -ENOMEM;

	skb_reserve(skb, NET_IP_ALIGN);
	skb->dev = netdev;
	skb->protocol = htons(ETH_P_IP);

	eth = skb_put(skb, ETH_HLEN);
	memcpy(eth->h_dest, qp->dest_mac, ETH_ALEN);
	memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);

	iph = skb_put(skb, sizeof(*iph));
	memset(iph, 0, sizeof(*iph));
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = qp->traffic_class;
	iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
			     CNUAS_BTH_LEN + chunk_len + CNUAS_ICRC_LEN);
	iph->id = 0;
	iph->frag_off = htons(IP_DF);
	iph->ttl = qp->hop_limit ?: 64;
	iph->protocol = IPPROTO_UDP;
	iph->saddr = src_ip;
	iph->daddr = qp->dest_ip;
	iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

	udph = skb_put(skb, sizeof(*udph));
	udph->source = htons(cnuas_udp_src_port(qp->qp_num,
						 qp->dest_qp_num));
	udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
	udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN +
			  chunk_len + CNUAS_ICRC_LEN);
	udph->check = 0;

	bth = skb_put(skb, CNUAS_BTH_LEN);
	cnuas_bth_init(bth);
	bth->opcode = opcode;
	cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
	cnuas_bth_set_psn(bth, resp_psn);
	/* READ_RESP doesn't take an explicit ACK; the requester
	 * treats the response stream itself as the ACK.
	 */
	cnuas_bth_set_ackreq(bth, false);

	payload = skb_put(skb, chunk_len);
	rc = cnuas_mr_read(mr, mr_offset, payload, chunk_len);
	if (rc) {
		kfree_skb(skb);
		return rc;
	}

	icrc = skb_put(skb, CNUAS_ICRC_LEN);
	memset(icrc, 0, CNUAS_ICRC_LEN);
	cnuas_finalize_icrc(skb);

	ret = dev_queue_xmit(skb);
	return ret < 0 ? ret : 0;
}

/*
 * Map a single-packet "ONLY" RC opcode to its multi-packet siblings.
 * Returns the FIRST/MIDDLE/LAST/ONLY opcode for a given fragment
 * position.  Relies on the IBA layout where FIRST/MIDDLE/LAST/ONLY
 * are contiguous values: SEND_FIRST..SEND_ONLY_IMM = 0x00..0x05,
 * WRITE_FIRST..WRITE_ONLY_IMM = 0x06..0x0B.
 *
 * @only_op   the ONLY-or-ONLY_IMM opcode that cnuas_opcode_for_send_wr
 *            returned (e.g. SEND_ONLY, SEND_ONLY_IMM, WRITE_ONLY,
 *            WRITE_ONLY_IMM).
 * @nfrags    total fragments this WR will produce (1 if no
 *            fragmentation needed).
 * @frag      0..nfrags-1.
 */
static u8 cnuas_frag_opcode(u8 only_op, u32 nfrags, u32 frag)
{
	bool has_imm = (only_op == CNUAS_OP_RC_SEND_ONLY_IMM) ||
		       (only_op == CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM);
	u8 base;       /* FIRST opcode for the family */

	if (nfrags == 1)
		return only_op;

	if (only_op == CNUAS_OP_RC_SEND_ONLY ||
	    only_op == CNUAS_OP_RC_SEND_ONLY_IMM) {
		base = CNUAS_OP_RC_SEND_FIRST;
		if (frag == 0)
			return base;                    /* FIRST */
		if (frag + 1 < nfrags)
			return base + 1;                /* MIDDLE */
		return has_imm ? CNUAS_OP_RC_SEND_LAST_IMM
			       : CNUAS_OP_RC_SEND_LAST;
	}
	/* WRITE family. */
	base = CNUAS_OP_RC_RDMA_WRITE_FIRST;
	if (frag == 0)
		return base;                            /* FIRST */
	if (frag + 1 < nfrags)
		return base + 1;                        /* MIDDLE */
	return has_imm ? CNUAS_OP_RC_RDMA_WRITE_LAST_IMM
		       : CNUAS_OP_RC_RDMA_WRITE_LAST;
}

/*
 * Responder side: build and push an RC ATOMIC_ACK frame back to
 * the requester.  Wire layout:
 *
 *   [eth 14] [ipv4 20] [udp 8] [bth 12] [aeth 4]
 *   [atomic_ack_eth 8] [icrc 4]
 *
 * The atomic ack uses the requester's ORIGINAL request PSN so it
 * threads cleanly into the requester's unacked queue / inflight
 * slot table -- same matching rule as a regular ACK.
 *
 * @original_value is the value AT THE TARGET VA BEFORE the
 * responder applied the operation; per IBA C9-104 the requester
 * stores this in its local SGE and uses it as the completion
 * pre-image (libibverbs surfaces it as IBV_WC_COMP_SWAP /
 * IBV_WC_FETCH_ADD result).
 */
static int cnuas_send_atomic_ack(struct cnuas_qp *qp, u32 req_psn,
				  u64 original_value)
{
	struct cnuas_adapter *adapter;
	struct net_device *netdev;
	struct sk_buff *skb;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *udph;
	struct cnuas_bth *bth;
	struct cnuas_aeth *aeth;
	struct cnuas_atomic_ack_eth *aack;
	u8 *icrc;
	u32 frame_len;
	__be32 src_ip;
	int ret;

	adapter = cnuas_net_get_primary_adapter();
	if (!adapter)
		return -ENETDOWN;
	netdev = adapter->netdev;
	if (!netif_running(netdev))
		return -ENETDOWN;

	src_ip = cnuas_select_src_ip(netdev);
	if (!src_ip)
		return -EADDRNOTAVAIL;

	frame_len = ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
		    CNUAS_BTH_LEN + CNUAS_AETH_LEN +
		    CNUAS_ATOMIC_ACK_ETH_LEN + CNUAS_ICRC_LEN;

	skb = netdev_alloc_skb(netdev, frame_len + NET_IP_ALIGN);
	if (!skb)
		return -ENOMEM;
	skb_reserve(skb, NET_IP_ALIGN);
	skb->dev = netdev;
	skb->protocol = htons(ETH_P_IP);

	eth = skb_put(skb, ETH_HLEN);
	memcpy(eth->h_dest, qp->dest_mac, ETH_ALEN);
	memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
	eth->h_proto = htons(ETH_P_IP);

	iph = skb_put(skb, sizeof(*iph));
	memset(iph, 0, sizeof(*iph));
	iph->version = 4;
	iph->ihl = 5;
	iph->tos = qp->traffic_class;
	iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
			     CNUAS_BTH_LEN + CNUAS_AETH_LEN +
			     CNUAS_ATOMIC_ACK_ETH_LEN +
			     CNUAS_ICRC_LEN);
	iph->frag_off = htons(IP_DF);
	iph->ttl = qp->hop_limit ?: 64;
	iph->protocol = IPPROTO_UDP;
	iph->saddr = src_ip;
	iph->daddr = qp->dest_ip;
	iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

	udph = skb_put(skb, sizeof(*udph));
	udph->source = htons(cnuas_udp_src_port(qp->qp_num,
						 qp->dest_qp_num));
	udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
	udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN +
			  CNUAS_AETH_LEN +
			  CNUAS_ATOMIC_ACK_ETH_LEN +
			  CNUAS_ICRC_LEN);
	udph->check = 0;

	bth = skb_put(skb, CNUAS_BTH_LEN);
	cnuas_bth_init(bth);
	bth->opcode = CNUAS_OP_RC_ATOMIC_ACK;
	cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
	cnuas_bth_set_psn(bth, req_psn);
	cnuas_bth_set_ackreq(bth, false);

	aeth = skb_put(skb, CNUAS_AETH_LEN);
	cnuas_aeth_init(aeth);
	cnuas_aeth_set_syndrome(aeth, CNUAS_AETH_ACK_OK);
	cnuas_aeth_set_msn(aeth, req_psn);

	aack = skb_put(skb, CNUAS_ATOMIC_ACK_ETH_LEN);
	cnuas_atomic_ack_eth_set(aack, original_value);

	icrc = skb_put(skb, CNUAS_ICRC_LEN);
	memset(icrc, 0, CNUAS_ICRC_LEN);
	cnuas_finalize_icrc(skb);

	ret = dev_queue_xmit(skb);
	return ret < 0 ? ret : 0;
}

static int cnuas_post_send(struct ib_qp *ibqp,
			    const struct ib_send_wr *wr,
			    const struct ib_send_wr **bad_wr)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	struct cnuas_adapter *adapter;
	struct net_device *netdev;
	unsigned long flags;
	int ret = 0;

	if (qp->state != CNUAS_QP_STATE_RTS) {
		*bad_wr = wr;
		return -EINVAL;
	}

	adapter = cnuas_net_get_primary_adapter();
	if (!adapter) {
		*bad_wr = wr;
		return -ENETDOWN;
	}
	netdev = adapter->netdev;

	if (!netif_running(netdev)) {
		*bad_wr = wr;
		return -ENETDOWN;
	}

	spin_lock_irqsave(&qp->sq_lock, flags);

	while (wr) {
		u32 payload_len = 0;
		u8 only_op;
		int i;

		/*
		 * Reject WRs before the QP has been fully wired to a
		 * destination.  In RoCEv2 mode this means modify_qp(RTR)
		 * with an AH that pointed at RDMA_AH_ATTR_TYPE_ROCE
		 * (sets qp->is_roce).  In native-IB mode (Phase I4) the
		 * destination is the LID latched into qp->dest_lid by
		 * modify_qp(RTR) with an AH of type RDMA_AH_ATTR_TYPE_IB;
		 * is_roce stays false but we have a valid LID to route
		 * to, so we honour the WR.  UD QPs need no connection-
		 * wide destination (the AH lives on the WR) so they pass
		 * either guard.
		 */
		{
			enum rdma_link_layer ll = cnuas_port_link_layer(1);
			bool ud_like = qp->qp_type == IB_QPT_UD
				    || qp->qp_type == IB_QPT_SMI
				    || qp->qp_type == IB_QPT_GSI;
			bool have_dest = qp->is_roce
				      || ud_like
				      || (ll == IB_LINK_LAYER_INFINIBAND
					  && qp->dest_lid != 0);

			if (!have_dest) {
				ret = -EOPNOTSUPP;
				*bad_wr = wr;
				break;
			}
		}

		only_op = cnuas_opcode_for_send_wr(wr, qp->qp_type);
		if (only_op == 0xff) {
			ret = -EOPNOTSUPP;
			*bad_wr = wr;
			break;
		}

		for (i = 0; i < wr->num_sge; i++)
			payload_len += wr->sg_list[i].length;

		/* ---- UD send -------------------------------------- *
		 *
		 * UD frames are always single-packet (IBA C9-42: no
		 * fragmentation, payload <= path_mtu).  No reliability
		 * (no PSN tracking, no ACK, no unacked-list), no
		 * connection (destination MAC/IP/QPN come from the
		 * per-WR ud_wr.ah + ud_wr.remote_qpn instead of from
		 * qp->dest_*).  Wire layout:
		 *
		 *   [eth][ipv4][udp][bth][deth][payload][icrc]
		 */
		if (qp->qp_type == IB_QPT_UD ||
		    qp->qp_type == IB_QPT_SMI ||
		    qp->qp_type == IB_QPT_GSI) {
			const struct ib_ud_wr *uwr = ud_wr(wr);
			struct cnuas_ah *ah;
			struct sk_buff *skb;
			struct ethhdr *eth;
			struct iphdr *iph;
			struct udphdr *udph;
			struct cnuas_bth *bth;
			struct cnuas_deth *deth;
			u8 *payload, *icrc;
			__be32 src_ip;
			u32 frame_len;
			bool consumer_signaled = qp->sq_sig_all ||
						 (wr->send_flags &
						  IB_SEND_SIGNALED);

			if (!uwr->ah) {
				ret = -EINVAL;
				*bad_wr = wr;
				break;
			}
			ah = to_cnuas_ah(uwr->ah);
			if (ah->ah_type != RDMA_AH_ATTR_TYPE_ROCE) {
				ret = -EOPNOTSUPP;
				*bad_wr = wr;
				break;
			}
			if (payload_len > qp->path_mtu_bytes) {
				ret = -EMSGSIZE;
				*bad_wr = wr;
				break;
			}

			src_ip = cnuas_select_src_ip(netdev);
			if (!src_ip) {
				ret = -EADDRNOTAVAIL;
				*bad_wr = wr;
				break;
			}

			frame_len = ETH_HLEN + sizeof(*iph) +
				    sizeof(*udph) + CNUAS_BTH_LEN +
				    CNUAS_DETH_LEN + payload_len +
				    CNUAS_ICRC_LEN;
			skb = netdev_alloc_skb(netdev,
					       frame_len + NET_IP_ALIGN);
			if (!skb) {
				ret = -ENOMEM;
				*bad_wr = wr;
				break;
			}
			skb_reserve(skb, NET_IP_ALIGN);
			skb->dev = netdev;
			skb->protocol = htons(ETH_P_IP);

			eth = skb_put(skb, ETH_HLEN);
			memcpy(eth->h_dest, ah->dmac, ETH_ALEN);
			memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
			eth->h_proto = htons(ETH_P_IP);

			iph = skb_put(skb, sizeof(*iph));
			memset(iph, 0, sizeof(*iph));
			iph->version = 4;
			iph->ihl = 5;
			iph->tos = ah->traffic_class;
			iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
					     CNUAS_BTH_LEN +
					     CNUAS_DETH_LEN + payload_len +
					     CNUAS_ICRC_LEN);
			iph->frag_off = htons(IP_DF);
			iph->ttl = ah->hop_limit ?: 64;
			iph->protocol = IPPROTO_UDP;
			iph->saddr = src_ip;
			iph->daddr = ah->dest_ip;
			iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

			udph = skb_put(skb, sizeof(*udph));
			udph->source = htons(cnuas_udp_src_port(
				qp->qp_num, uwr->remote_qpn));
			udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
			udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN +
					  CNUAS_DETH_LEN + payload_len +
					  CNUAS_ICRC_LEN);
			udph->check = 0;

			bth = skb_put(skb, CNUAS_BTH_LEN);
			cnuas_bth_init(bth);
			bth->opcode = only_op;
			cnuas_bth_set_dqpn(bth, uwr->remote_qpn);
			cnuas_bth_set_psn(bth, qp->next_psn);
			/* AckReq is meaningless on UD (no ACKs). */

			deth = skb_put(skb, CNUAS_DETH_LEN);
			cnuas_deth_set(deth, uwr->remote_qkey, qp->qp_num);

			if (payload_len) {
				payload = skb_put(skb, payload_len);
				ret = cnuas_copy_sge_slice(qp, wr, 0,
							    payload_len,
							    payload);
				if (ret) {
					kfree_skb(skb);
					*bad_wr = wr;
					goto out_unlock;
				}
			}

			icrc = skb_put(skb, CNUAS_ICRC_LEN);
			memset(icrc, 0, CNUAS_ICRC_LEN);
			cnuas_finalize_icrc(skb);

			/* UD has no reliability layer: post a SEND
			 * completion immediately if the consumer asked
			 * for one.  Real HCAs do the same -- there's no
			 * ACK to wait for.
			 */
			if (consumer_signaled)
				cnuas_cq_add_entry(qp->send_cq, qp->qp_num,
						    wr->wr_id, payload_len,
						    IB_WC_SUCCESS,
						    IB_WC_SEND);

			ret = dev_queue_xmit(skb);
			if (ret < 0) {
				*bad_wr = wr;
				break;
			}
			ret = 0;
			qp->next_psn = (qp->next_psn + 1) & 0xffffff;
			wr = wr->next;
			continue;
		}

		/* READ_REQ is always a single packet (the response
		 * stream is what gets fragmented, by the responder).
		 * Same for any future atomic opcodes.  The SEND and
		 * WRITE families take the fragmentation path below.
		 */
		if (only_op == CNUAS_OP_RC_RDMA_READ_REQ) {
			struct sk_buff *skb;
			u32 psn = qp->next_psn;
			bool signaled = true;   /* READ always signaled */
			const struct ib_rdma_wr *rwr = rdma_wr(wr);
			u32 reth_length = wr->num_sge ?
					  wr->sg_list[0].length : 0;

			/* Throttle on the consumer's max_send_wr (one
			 * inflight slot per WR, not per fragment).
			 */
			if (qp->in_flight_wrs >= qp->max_send_window) {
				ret = -ENOMEM;
				*bad_wr = wr;
				break;
			}

			ret = cnuas_build_skb(
				qp, adapter, wr, only_op, psn,
				true /* include_reth */,
				rwr->remote_addr, rwr->rkey, reth_length,
				0, 0,
				true /* ackreq */, &skb);
			if (ret) {
				*bad_wr = wr;
				break;
			}
			ret = cnuas_register_read_inflight(qp, wr, psn);
			if (ret) {
				kfree_skb(skb);
				*bad_wr = wr;
				break;
			}
			ret = cnuas_qp_enqueue_unacked(qp, psn, wr->wr_id,
							payload_len,
							IB_WC_RDMA_READ,
							signaled, skb);
			if (ret) {
				/* Never queued, so no response will ever
				 * retire the inflight slot. */
				cnuas_cancel_inflight(qp, psn);
				kfree_skb(skb);
				*bad_wr = wr;
				break;
			}
			ret = dev_queue_xmit(skb);
			if (ret < 0) {
				*bad_wr = wr;
				break;
			}
			ret = 0;
			qp->next_psn = (qp->next_psn + 1) & 0xffffff;
			wr = wr->next;
			continue;
		}

		/* RC atomic: single-packet [BTH][AtomicETH][ICRC] frame,
		 * always signaled (the consumer's landing buffer can't
		 * be reused until the pre-image arrives in it).  The
		 * builder is tiny because there's no fragmentation and
		 * no SGE-payload copy -- the request is fully described
		 * by the consumer-supplied (remote_addr, rkey, swap,
		 * compare) tuple from struct ib_atomic_wr.
		 */
		if (only_op == CNUAS_OP_RC_CMP_AND_SWAP ||
		    only_op == CNUAS_OP_RC_FETCH_AND_ADD) {
			struct sk_buff *skb;
			struct ethhdr *eth;
			struct iphdr *iph;
			struct udphdr *udph;
			struct cnuas_bth *bth;
			struct cnuas_atomic_eth *aeth_req;
			u8 *icrc;
			u32 psn = qp->next_psn;
			u32 frame_len;
			__be32 src_ip;
			const struct ib_atomic_wr *awr = atomic_wr(wr);
			u8 kind = (only_op == CNUAS_OP_RC_CMP_AND_SWAP) ?
				  CNUAS_INFLIGHT_ATOMIC_CMP_SWP :
				  CNUAS_INFLIGHT_ATOMIC_FETCH_ADD;
			enum ib_wc_opcode wc_op =
				(only_op == CNUAS_OP_RC_CMP_AND_SWAP) ?
				IB_WC_COMP_SWAP : IB_WC_FETCH_ADD;

			/* Atomics are tiny single-packet 28-byte BTH+
			 * AtomicETH frames with a single 8-byte ack;
			 * the responder turns each into a local
			 * cmpxchg/atomic64_add_return.  Userspace
			 * throttles via its own tx_depth accounting
			 * (perftest, libfabric, MPI all do this).
			 * We don't add a separate in_flight_wrs cap
			 * here because in software-emulated execution
			 * the producer can outrun the consumer's
			 * ibv_poll_cq ioctl rate by a wide margin, and
			 * an aggressive cap surfaces as spurious
			 * ENOMEM at perfectly reasonable workloads.
			 * The slot table (1024 entries) and the
			 * unacked-list kmalloc are the natural
			 * back-pressure points.
			 */
			src_ip = cnuas_select_src_ip(netdev);
			if (!src_ip) {
				ret = -EADDRNOTAVAIL;
				*bad_wr = wr;
				break;
			}

			frame_len = ETH_HLEN + sizeof(*iph) +
				    sizeof(*udph) + CNUAS_BTH_LEN +
				    CNUAS_ATOMIC_ETH_LEN +
				    CNUAS_ICRC_LEN;
			skb = netdev_alloc_skb(netdev,
					       frame_len + NET_IP_ALIGN);
			if (!skb) {
				ret = -ENOMEM;
				*bad_wr = wr;
				break;
			}
			skb_reserve(skb, NET_IP_ALIGN);
			skb->dev = netdev;
			skb->protocol = htons(ETH_P_IP);

			eth = skb_put(skb, ETH_HLEN);
			memcpy(eth->h_dest, qp->dest_mac, ETH_ALEN);
			memcpy(eth->h_source, netdev->dev_addr, ETH_ALEN);
			eth->h_proto = htons(ETH_P_IP);

			iph = skb_put(skb, sizeof(*iph));
			memset(iph, 0, sizeof(*iph));
			iph->version = 4;
			iph->ihl = 5;
			iph->tos = qp->traffic_class;
			iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) +
					     CNUAS_BTH_LEN +
					     CNUAS_ATOMIC_ETH_LEN +
					     CNUAS_ICRC_LEN);
			iph->frag_off = htons(IP_DF);
			iph->ttl = qp->hop_limit ?: 64;
			iph->protocol = IPPROTO_UDP;
			iph->saddr = src_ip;
			iph->daddr = qp->dest_ip;
			iph->check = ip_fast_csum((u8 *)iph, iph->ihl);

			udph = skb_put(skb, sizeof(*udph));
			udph->source = htons(cnuas_udp_src_port(
				qp->qp_num, qp->dest_qp_num));
			udph->dest = htons(CNUAS_ROCE_UDP_DPORT);
			udph->len = htons(sizeof(*udph) + CNUAS_BTH_LEN +
					  CNUAS_ATOMIC_ETH_LEN +
					  CNUAS_ICRC_LEN);
			udph->check = 0;

			bth = skb_put(skb, CNUAS_BTH_LEN);
			cnuas_bth_init(bth);
			bth->opcode = only_op;
			cnuas_bth_set_dqpn(bth, qp->dest_qp_num);
			cnuas_bth_set_psn(bth, psn);
			cnuas_bth_set_ackreq(bth, true);

			aeth_req = skb_put(skb, CNUAS_ATOMIC_ETH_LEN);
			cnuas_atomic_eth_set(aeth_req,
					      awr->remote_addr,
					      awr->rkey,
					      awr->swap,
					      awr->compare_add);

			icrc = skb_put(skb, CNUAS_ICRC_LEN);
			memset(icrc, 0, CNUAS_ICRC_LEN);
			cnuas_finalize_icrc(skb);

			ret = cnuas_register_atomic_inflight(qp, wr, psn,
							      kind);
			if (ret) {
				kfree_skb(skb);
				*bad_wr = wr;
				break;
			}
			ret = cnuas_qp_enqueue_unacked(qp, psn, wr->wr_id,
							sizeof(u64), wc_op,
							true /* signaled */,
							skb);
			if (ret) {
				/* Never queued, so no atomic ack will
				 * ever retire the inflight slot. */
				cnuas_cancel_inflight(qp, psn);
				kfree_skb(skb);
				*bad_wr = wr;
				break;
			}
			ret = dev_queue_xmit(skb);
			if (ret < 0) {
				*bad_wr = wr;
				break;
			}
			ret = 0;
			qp->next_psn = (qp->next_psn + 1) & 0xffffff;
			wr = wr->next;
			continue;
		}

		/* SEND / WRITE family: fragment by path_mtu. */
		{
			enum ib_wc_opcode wc_op = cnuas_op_is_write(only_op) ?
						  IB_WC_RDMA_WRITE :
						  IB_WC_SEND;
			bool consumer_signaled = qp->sq_sig_all ||
						 (wr->send_flags &
						  IB_SEND_SIGNALED);
			u32 mtu = qp->path_mtu_bytes;
			u32 nfrags;
			u32 sge_offset = 0;
			u32 frag;
			u64 reth_addr = 0;
			u32 reth_rkey = 0;
			bool needs_reth = cnuas_op_is_write(only_op);

			if (needs_reth) {
				const struct ib_rdma_wr *rwr = rdma_wr(wr);

				reth_addr = rwr->remote_addr;
				reth_rkey = rwr->rkey;
			}

			nfrags = payload_len ?
				 ((payload_len + mtu - 1) / mtu) : 1;

			/* Throttle on the consumer's max_send_wr (one
			 * inflight slot per WR, not per fragment).
			 * The unacked-fragment count grows nfrags per
			 * WR but is bounded by max_send_wr * nfrags,
			 * which is fine as long as we don't reject
			 * legitimate posts.
			 */
			if (qp->in_flight_wrs >= qp->max_send_window) {
				ret = -ENOMEM;
				*bad_wr = wr;
				break;
			}

			for (frag = 0; frag < nfrags; frag++) {
				struct sk_buff *skb;
				u32 psn = qp->next_psn;
				u32 chunk = (frag + 1 == nfrags) ?
					    (payload_len - sge_offset) :
					    mtu;
				bool is_last = (frag + 1 == nfrags);
				bool include_reth = needs_reth && (frag == 0);
				u8 op = cnuas_frag_opcode(only_op, nfrags,
							   frag);
				u32 reth_length = needs_reth ? payload_len : 0;
				bool frag_signaled =
					is_last ? consumer_signaled : false;
				u64 frag_wr_id = is_last ? wr->wr_id : 0;
				u32 frag_bytes = is_last ? payload_len : 0;

				ret = cnuas_build_skb(
					qp, adapter, wr, op, psn,
					include_reth,
					reth_addr, reth_rkey, reth_length,
					sge_offset, chunk,
					/* ackreq only on LAST/ONLY: the
					 * responder still NAK-rewinds
					 * gaps, so non-LAST fragments
					 * don't need an explicit ACK.
					 */
					is_last, &skb);
				if (ret) {
					*bad_wr = wr;
					goto fragloop_out;
				}

				ret = cnuas_qp_enqueue_unacked(
					qp, psn, frag_wr_id, frag_bytes,
					wc_op, frag_signaled, skb);
				if (ret) {
					kfree_skb(skb);
					*bad_wr = wr;
					goto fragloop_out;
				}

				ret = dev_queue_xmit(skb);
				if (ret < 0) {
					*bad_wr = wr;
					goto fragloop_out;
				}
				ret = 0;
				qp->next_psn = (qp->next_psn + 1) & 0xffffff;
				sge_offset += chunk;
			}
		}
fragloop_out:
		if (ret)
			break;
		wr = wr->next;
	}

out_unlock:
	spin_unlock_irqrestore(&qp->sq_lock, flags);
	return ret;
}

/*
 * Receive Work Queue posting.
 *
 * For each WR, find the MR that contains the SGE's [addr, length)
 * range, take a reference on it, and latch (mr, offset, length) into
 * a recv_ring slot before bumping the producer pointer.  We do NOT
 * pin the user buffer separately: for a host MR the application's
 * prior ibv_reg_mr already pinned it (ib_umem_get in
 * cnuas_reg_user_mr), and for a peer MR the dma-buf import holds the
 * exporter's range.  What the slot's reference adds is protection
 * against the consumer deregistering while receives are still armed.
 *
 * The Phase H2 ring is per-QP and treats SGEs above the first as
 * an error (matches rxe's behaviour for the simple-WQE case); the
 * vast majority of consumers (rxe, perftest, libibverbs samples)
 * already fit in one SGE per recv WR.
 */
/*
 * Resolve and validate the single SGE of a receive WR into a ring
 * slot.  Returns a referenced MR through *out_mr on success; the
 * caller owns that reference and hands it to the slot.
 */
static int cnuas_recv_sge_resolve(struct cnuas_dev *dev,
				   const struct ib_sge *sge,
				   struct cnuas_mr **out_mr, u64 *out_off)
{
	struct cnuas_mr *mr;
	int rc;

	mr = cnuas_mr_get_by_lkey(dev, sge->lkey);
	if (!mr)
		return -EINVAL;

	/* A receive lands bytes in the region: without LOCAL_WRITE the
	 * consumer never asked for that. */
	if (!cnuas_mr_allows(mr, IB_ACCESS_LOCAL_WRITE)) {
		cnuas_mr_put(mr);
		return -EACCES;
	}

	rc = cnuas_mr_offset(mr, sge->addr, sge->length, out_off);
	if (rc) {
		cnuas_mr_put(mr);
		return -EINVAL;
	}

	*out_mr = mr;
	return 0;
}

/*
 * Recv-WQE pop helpers.
 *
 * Each QP either owns a private recv_ring or borrows one from a
 * shared SRQ (qp->srq != NULL).  Three RX call sites in
 * cnuas_rx_handle_data need to "peek then commit" a recv WQE
 * (because we want to validate the payload-vs-slot.length BEFORE
 * advancing head).  These helpers keep that two-step under the
 * right lock for whichever backing ring the QP uses.
 *
 * Returns true on success and copies the slot contents into
 * *out_slot; on empty, returns false (caller sends RNR or sets
 * up rx_msg as appropriate).  If true and the caller decides to
 * commit (typical: copy succeeded), it calls
 * cnuas_qp_recv_commit().  If the caller bails (e.g. payload
 * too large), DO NOT commit -- the slot remains at the head of
 * the ring for the peer's retransmit.
 *
 * MR reference ownership: the ring holds one reference per armed
 * slot.  cnuas_qp_recv_commit() hands that reference to the caller's
 * copy of the slot, which must eventually cnuas_mr_put() it (or pass
 * it on to qp->rx_msg, which does).  cnuas_qp_recv_bail() leaves the
 * reference with the ring and the caller's copy becomes stale --
 * that is why the caller must not touch pop.slot after bailing.
 */
struct cnuas_recv_pop {
	struct cnuas_recv_wqe slot;
	bool from_srq;
};

static bool cnuas_qp_recv_peek(struct cnuas_qp *qp,
				struct cnuas_recv_pop *out,
				unsigned long *flags_out)
{
	if (qp->srq) {
		struct cnuas_srq *srq = qp->srq;
		u32 idx;

		spin_lock_irqsave(&srq->lock, *flags_out);
		if (srq->head == srq->tail) {
			spin_unlock_irqrestore(&srq->lock, *flags_out);
			return false;
		}
		idx = srq->head & (srq->ring_size - 1);
		out->slot = srq->ring[idx];
		out->from_srq = true;
		/* Note: spinlock held by caller until commit/bail. */
		return true;
	}

	spin_lock_irqsave(&qp->rq_lock, *flags_out);
	if (!qp->recv_ring || qp->recv_head == qp->recv_tail) {
		spin_unlock_irqrestore(&qp->rq_lock, *flags_out);
		return false;
	}
	{
		u32 idx = qp->recv_head & (qp->recv_ring_size - 1);

		out->slot = qp->recv_ring[idx];
	}
	out->from_srq = false;
	return true;
}

static void cnuas_qp_recv_commit(struct cnuas_qp *qp,
				  struct cnuas_recv_pop *pop,
				  unsigned long flags)
{
	if (pop->from_srq) {
		struct cnuas_srq *srq = qp->srq;
		u32 idx = srq->head & (srq->ring_size - 1);

		/* The MR reference moves to pop->slot; clear the ring's
		 * pointer rather than putting it. */
		srq->ring[idx].mr = NULL;
		srq->ring[idx].used = 0;
		srq->head++;
		spin_unlock_irqrestore(&srq->lock, flags);
	} else {
		u32 idx = qp->recv_head & (qp->recv_ring_size - 1);

		qp->recv_ring[idx].mr = NULL;
		qp->recv_ring[idx].used = 0;
		qp->recv_head++;
		spin_unlock_irqrestore(&qp->rq_lock, flags);
	}
}

static void cnuas_qp_recv_bail(struct cnuas_qp *qp,
				struct cnuas_recv_pop *pop,
				unsigned long flags)
{
	if (pop->from_srq)
		spin_unlock_irqrestore(&qp->srq->lock, flags);
	else
		spin_unlock_irqrestore(&qp->rq_lock, flags);
}

/* ---- SRQ verbs (cnuasnic-srq) -----------------------------------------
 *
 * A Shared Receive Queue is a recv ring that multiple QPs (within
 * the same PD) draw inbound SEND buffers from instead of each
 * having their own per-QP recv_ring.  This is the scaling pattern
 * for any server with many client QPs: post once into the SRQ pool,
 * any client that arrives consumes from the pool.
 *
 * Implementation:
 *   - struct cnuas_srq holds a private power-of-two ring identical
 *     in shape to a QP's recv_ring, plus its own spinlock.
 *   - create_qp captures attr->srq into qp->srq; if set, the QP's
 *     own recv_ring is left NULL.
 *   - cnuas_rx_handle_data's three SEND-consume call sites use the
 *     recv_peek/commit/bail helpers above which transparently pick
 *     qp->srq->ring when set.
 *
 * Not implemented in this revision: the SRQ_LIMIT_REACHED async
 * event.  modify_srq accepts attr->srq_limit (stored as
 * informational) but we don't fire an event when head crosses below
 * it.  No consumer in our gate set (ibv_srq_pingpong) uses the
 * event; defer until something does.
 */

static int cnuas_create_srq(struct ib_srq *ibsrq,
			     struct ib_srq_init_attr *attr,
			     struct ib_udata *udata)
{
	struct cnuas_srq *srq = to_cnuas_srq(ibsrq);
	u32 size;

	if (attr->srq_type != IB_SRQT_BASIC)
		return -EOPNOTSUPP;
	if (attr->attr.max_wr == 0 || attr->attr.max_wr > CNUAS_MAX_QP_WR)
		return -EINVAL;
	if (attr->attr.max_sge < 1 || attr->attr.max_sge > CNUAS_MAX_SGE)
		return -EINVAL;

	size = roundup_pow_of_two(attr->attr.max_wr);
	srq->ring = kcalloc(size, sizeof(*srq->ring), GFP_KERNEL);
	if (!srq->ring)
		return -ENOMEM;
	srq->ring_size = size;
	srq->head = 0;
	srq->tail = 0;
	srq->srq_limit = attr->attr.srq_limit;
	spin_lock_init(&srq->lock);

	/* Report the actually-allocated depth back to userspace; the
	 * consumer's local accounting then matches our ring.  We
	 * leave max_sge as-requested -- post_srq_recv only honours
	 * sg_list[0] (matches the QP-private path).
	 */
	attr->attr.max_wr = size;
	return 0;
}

static int cnuas_modify_srq(struct ib_srq *ibsrq, struct ib_srq_attr *attr,
			     enum ib_srq_attr_mask attr_mask,
			     struct ib_udata *udata)
{
	struct cnuas_srq *srq = to_cnuas_srq(ibsrq);

	if (attr_mask & IB_SRQ_MAX_WR) {
		/* Resizing a live SRQ is messy (would need to migrate
		 * pending entries) and no consumer we care about does
		 * it.  Refuse with -ENOSYS rather than silently
		 * ignoring it.
		 */
		return -ENOSYS;
	}
	if (attr_mask & IB_SRQ_LIMIT)
		srq->srq_limit = attr->srq_limit;
	return 0;
}

static int cnuas_query_srq(struct ib_srq *ibsrq, struct ib_srq_attr *attr)
{
	struct cnuas_srq *srq = to_cnuas_srq(ibsrq);

	attr->max_wr = srq->ring_size;
	attr->max_sge = 1;     /* matches what post_srq_recv honours */
	attr->srq_limit = srq->srq_limit;
	return 0;
}

static int cnuas_destroy_srq(struct ib_srq *ibsrq, struct ib_udata *udata)
{
	struct cnuas_srq *srq = to_cnuas_srq(ibsrq);

	/* Caller (ib_core) guarantees no QPs reference us by the
	 * time destroy_srq runs (it tears down QPs first).  Release
	 * the MR references still held by armed slots, then free the
	 * ring; the surrounding ibsrq embedded object is freed by the
	 * verbs core.
	 */
	if (srq->ring) {
		u32 i;

		for (i = 0; i < srq->ring_size; i++)
			if (srq->ring[i].mr)
				cnuas_recv_wqe_clear(&srq->ring[i]);
	}
	kfree(srq->ring);
	srq->ring = NULL;
	srq->ring_size = 0;
	return 0;
}

static int cnuas_post_srq_recv(struct ib_srq *ibsrq,
				const struct ib_recv_wr *wr,
				const struct ib_recv_wr **bad_wr)
{
	struct cnuas_srq *srq = to_cnuas_srq(ibsrq);
	struct cnuas_dev *dev = cnuas_dev_get();
	unsigned long flags;
	int ret = 0;

	if (!dev) {
		*bad_wr = wr;
		return -ENETDOWN;
	}

	spin_lock_irqsave(&srq->lock, flags);

	while (wr) {
		struct cnuas_recv_wqe *slot;
		const struct ib_sge *sge;
		struct cnuas_mr *mr;
		u64 mr_off;
		u32 idx;

		if (srq->tail - srq->head >= srq->ring_size) {
			ret = -ENOMEM;
			*bad_wr = wr;
			break;
		}

		if (wr->num_sge < 1) {
			ret = -EINVAL;
			*bad_wr = wr;
			break;
		}

		sge = &wr->sg_list[0];
		/* MR lookup goes via the device's global xarray
		 * (lkey -> cnuas_mr); the SRQ is per-PD but MRs are
		 * per-device.  Same code path as the QP-private
		 * post_recv just dispatched without a QP context.
		 */
		ret = cnuas_recv_sge_resolve(dev, sge, &mr, &mr_off);
		if (ret) {
			*bad_wr = wr;
			break;
		}

		idx = srq->tail & (srq->ring_size - 1);
		slot = &srq->ring[idx];
		slot->wr_id = wr->wr_id;
		slot->mr = mr;		/* reference transferred to the slot */
		slot->mr_offset = mr_off;
		slot->length = sge->length;
		slot->used = 1;
		smp_wmb();
		srq->tail++;

		wr = wr->next;
	}

	spin_unlock_irqrestore(&srq->lock, flags);
	return ret;
}

static int cnuas_post_recv(struct ib_qp *ibqp,
			    const struct ib_recv_wr *wr,
			    const struct ib_recv_wr **bad_wr)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	unsigned long flags;
	int ret = 0;

	if (qp->srq) {
		/* Per IBA: post_recv on an SRQ-backed QP is illegal;
		 * the consumer must use post_srq_recv on the SRQ
		 * directly.  Surface as -EINVAL to match mlx5/rxe.
		 */
		*bad_wr = wr;
		return -EINVAL;
	}

	if (!qp->recv_ring) {
		*bad_wr = wr;
		return -EINVAL;
	}

	spin_lock_irqsave(&qp->rq_lock, flags);

	while (wr) {
		struct cnuas_recv_wqe *slot;
		const struct ib_sge *sge;
		struct cnuas_mr *mr;
		u64 mr_off;
		u32 idx;

		if (qp->recv_tail - qp->recv_head >= qp->recv_ring_size) {
			ret = -ENOMEM;
			*bad_wr = wr;
			break;
		}

		if (wr->num_sge < 1) {
			ret = -EINVAL;
			*bad_wr = wr;
			break;
		}

		sge = &wr->sg_list[0];
		ret = cnuas_recv_sge_resolve(qp->dev, sge, &mr, &mr_off);
		if (ret) {
			*bad_wr = wr;
			break;
		}

		idx = qp->recv_tail & (qp->recv_ring_size - 1);
		slot = &qp->recv_ring[idx];
		slot->wr_id = wr->wr_id;
		slot->mr = mr;		/* reference transferred to the slot */
		slot->mr_offset = mr_off;
		slot->length = sge->length;
		slot->used = 1;
		smp_wmb();
		qp->recv_tail++;

		wr = wr->next;
	}

	spin_unlock_irqrestore(&qp->rq_lock, flags);
	return ret;
}

/*
 * RoCEv2 receive notifier.
 *
 * cnuas_net classifies each inbound frame and calls us in NAPI
 * (softirq) context with the L2-headed skb plus the (l3_proto,
 * l4_dport) tuple.  We claim UDP frames bound for RoCEv2 dport
 * 4791, walk eth+ipv4+udp+bth, find the destination QP by
 * bth.dqpn, pop the next recv WQE off its ring, copy the payload
 * into the WQE's pinned user buffer, generate a recv CQE, and
 * report consumed=1 / NOTIFY_STOP so the netdev's NAPI loop knows
 * to skip its normal Linux IP-stack hand-off for this skb.
 */
/*
 * Handle a received ACK / NAK frame.
 *
 * Pure sender-side state-machine wakeup: parse the AETH, hand the
 * (ack_psn, syndrome) tuple to cnuas_qp_absorb_ack which retires
 * matched WRs from the unacked list and generates their send
 * completions.
 */
static void cnuas_rx_handle_ack(struct cnuas_qp *qp,
				 const struct cnuas_bth *bth,
				 const u8 *payload, size_t payload_len)
{
	const struct cnuas_aeth *aeth;
	u32 ack_psn;
	u8 syndrome;

	if (payload_len < CNUAS_AETH_LEN)
		return;
	aeth = (const struct cnuas_aeth *)payload;
	syndrome = cnuas_aeth_get_syndrome(aeth);
	ack_psn = cnuas_bth_get_psn(bth);

	cnuas_qp_absorb_ack(qp, ack_psn, syndrome);
}

/*
 * Handle a received data frame (SEND or RDMA WRITE), single- or
 * multi-packet.
 *
 * PSN-ordering rules per IBA 9.7.5:
 *   - psn == expected_psn  -- deliver, advance expected_psn,
 *                              send ACK if BTH.ackreq is set.
 *   - psn < expected_psn   -- duplicate (peer didn't see our ACK).
 *                              Drop the data but re-send the ACK
 *                              for the most recent in-order PSN so
 *                              the peer can stop retransmitting.
 *   - psn > expected_psn   -- gap in the sequence.  Drop the data
 *                              and send NAK(PSN_SEQ_ERR) -- peer
 *                              must rewind and retry from
 *                              expected_psn.
 *
 * Multi-packet (FIRST + N*MIDDLE + LAST) assembly state lives on
 * qp->rx_msg.  IBA RC guarantees in-order delivery so at most one
 * message is being assembled at any moment.  On any hard error
 * (NAK_RKEY, NAK_OUT_OF_SEQ) we eagerly clear rx_msg.active so the
 * peer's retry can re-establish from FIRST.
 *
 * RNR (Receiver Not Ready) is signalled when a SEND_FIRST/SEND_ONLY
 * arrives with no posted recv WQE: send a NAK with the RNR
 * syndrome containing our min_rnr_timer, peer waits then retries.
 * RDMA WRITE doesn't RNR because it targets a pinned MR.
 */
static int cnuas_rx_handle_data(struct cnuas_qp *qp,
				 const struct cnuas_bth *bth,
				 const u8 *payload, size_t payload_len,
				 u32 psn)
{
	u64 wr_id;
	int ret;
	u8 op = bth->opcode;
	bool ack_req = !!(be32_to_cpu(bth->apsn) & 0x80000000u);
	bool is_write = cnuas_op_is_write(op);
	bool is_first =
		(op == CNUAS_OP_RC_SEND_FIRST) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_FIRST);
	bool is_middle =
		(op == CNUAS_OP_RC_SEND_MIDDLE) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_MIDDLE);
	bool is_last =
		(op == CNUAS_OP_RC_SEND_LAST) ||
		(op == CNUAS_OP_RC_SEND_LAST_IMM) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_LAST) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_LAST_IMM);
	bool is_only =
		(op == CNUAS_OP_RC_SEND_ONLY) ||
		(op == CNUAS_OP_RC_SEND_ONLY_IMM) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_ONLY) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM);
	bool wants_imm =
		(op == CNUAS_OP_RC_SEND_LAST_IMM) ||
		(op == CNUAS_OP_RC_SEND_ONLY_IMM) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_LAST_IMM) ||
		(op == CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM);
	u32 expected;
	s32 delta;

	expected = qp->expected_psn;
	delta = (s32)((psn - expected) << 8) >> 8;

	if (delta < 0) {
		/* Duplicate.  Re-ACK the last in-order PSN so the
		 * peer's retransmit timer stops.
		 */
		cnuas_send_ack(qp, (expected - 1) & 0xffffff,
				CNUAS_AETH_ACK_OK);
		return 0;
	}
	if (delta > 0) {
		/* Out-of-order.  Tell the peer to rewind. */
		cnuas_send_ack(qp, (expected - 1) & 0xffffff,
				CNUAS_AETH_NAK_OUT_OF_SEQ);
		/* If we were mid-message, drop it; the retransmit
		 * from FIRST will rebuild rx_msg cleanly.
		 */
		cnuas_rx_msg_reset(qp);
		return 0;
	}

	/* ---- WRITE family ------------------------------------- */
	if (is_write) {
		struct cnuas_dev *dev = qp->dev;
		const u8 *data;
		u32 data_len;
		u64 mr_off;

		if (is_first || is_only) {
			const struct cnuas_reth *reth;
			struct cnuas_mr *mr;
			u64 va;
			u32 rkey, dma_length;

			if (payload_len < CNUAS_RETH_LEN) {
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}
			reth = (const struct cnuas_reth *)payload;
			va = cnuas_reth_get_va(reth);
			rkey = cnuas_reth_get_rkey(reth);
			dma_length = cnuas_reth_get_dma_length(reth);

			mr = cnuas_mr_get_by_rkey(dev, rkey);
			if (!mr) {
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}
			/* A peer writing into our memory needs the
			 * region to have been registered for it. */
			if (!cnuas_mr_allows(mr, IB_ACCESS_REMOTE_WRITE) ||
			    cnuas_mr_offset(mr, va, dma_length, &mr_off)) {
				cnuas_mr_put(mr);
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}

			data = payload + CNUAS_RETH_LEN;
			data_len = payload_len - CNUAS_RETH_LEN;

			if (is_only) {
				if (data_len < dma_length) {
					cnuas_mr_put(mr);
					cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
					return 0;
				}
				data_len = dma_length;
			}

			ret = cnuas_mr_write(mr, mr_off, data, data_len);
			if (ret) {
				cnuas_mr_put(mr);
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}

			if (is_first) {
				/* Hold the reference for the rest of the
				 * message; MIDDLE/LAST reuse it. */
				cnuas_rx_msg_reset(qp);
				qp->rx_msg.active = true;
				qp->rx_msg.is_send = false;
				qp->rx_msg.wants_imm = false;
				qp->rx_msg.mr = mr;
				qp->rx_msg.rkey = rkey;
				qp->rx_msg.base_mr_offset = mr_off;
				qp->rx_msg.expected_total = dma_length;
				qp->rx_msg.received = data_len;
			} else {
				cnuas_mr_put(mr);
			}
		} else if (is_middle || is_last) {
			if (!qp->rx_msg.active || qp->rx_msg.is_send) {
				/* Stray MIDDLE/LAST without a FIRST is
				 * a peer-side protocol error.
				 */
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_OUT_OF_SEQ);
				cnuas_rx_msg_reset(qp);
				return 0;
			}
			data = payload;
			data_len = payload_len;
			if (qp->rx_msg.received + data_len >
			    qp->rx_msg.expected_total) {
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}
			ret = cnuas_mr_write(qp->rx_msg.mr,
					      qp->rx_msg.base_mr_offset +
					      qp->rx_msg.received,
					      data, data_len);
			if (ret) {
				cnuas_send_ack(qp, psn,
						CNUAS_AETH_NAK_RKEY);
				cnuas_rx_msg_reset(qp);
				return 0;
			}
			qp->rx_msg.received += data_len;
		}

		qp->expected_psn = (psn + 1) & 0xffffff;

		/* WRITE_LAST_IMM / WRITE_ONLY_IMM consumes a recv WQE
		 * to deliver the IMM data; plain WRITE does not.
		 */
		if ((is_last || is_only) && wants_imm) {
			u32 total = is_only ? qp->rx_msg.expected_total :
					      qp->rx_msg.received;

			/* Match what the consumer expects: IMM size
			 * (the dma_length) goes in the CQE byte_len. */
			if (is_last)
				total = qp->rx_msg.received;
			{
				struct cnuas_recv_pop pop;
				unsigned long lflags;

				if (cnuas_qp_recv_peek(qp, &pop, &lflags)) {
					wr_id = pop.slot.wr_id;
					/* Takes ownership of the slot's
					 * MR reference; the IMM carries no
					 * payload so nothing lands in it. */
					cnuas_qp_recv_commit(qp, &pop, lflags);
					cnuas_mr_put(pop.slot.mr);
					cnuas_cq_add_entry(
						qp->recv_cq, qp->qp_num,
						wr_id, total, IB_WC_SUCCESS,
						IB_WC_RECV_RDMA_WITH_IMM);
				}
			}
		}

		if (is_last || is_only)
			cnuas_rx_msg_reset(qp);

		if (ack_req)
			cnuas_send_ack(qp, psn, CNUAS_AETH_ACK_OK);
		return 0;
	}

	/* ---- SEND family -------------------------------------- */
	if (is_only) {
		/* Fast path: single-packet SEND, fully self-contained. */
		struct cnuas_recv_pop pop;
		unsigned long lflags;

		if (!cnuas_qp_recv_peek(qp, &pop, &lflags)) {
			cnuas_send_ack(qp, psn,
					CNUAS_AETH_CODE_RNR |
					(qp->min_rnr_timer & 0x1f));
			return 0;
		}

		if (payload_len > pop.slot.length) {
			cnuas_qp_recv_bail(qp, &pop, lflags);
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			return 0;
		}

		ret = cnuas_mr_write(pop.slot.mr, pop.slot.mr_offset,
				      payload, payload_len);
		if (ret) {
			cnuas_qp_recv_bail(qp, &pop, lflags);
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			return 0;
		}
		wr_id = pop.slot.wr_id;
		/* Takes ownership of the slot's MR reference. */
		cnuas_qp_recv_commit(qp, &pop, lflags);
		cnuas_mr_put(pop.slot.mr);
		qp->expected_psn = (psn + 1) & 0xffffff;

		cnuas_cq_add_entry(qp->recv_cq, qp->qp_num, wr_id,
				    payload_len, IB_WC_SUCCESS,
				    wants_imm ? IB_WC_RECV_RDMA_WITH_IMM
					      : IB_WC_RECV);

		if (ack_req)
			cnuas_send_ack(qp, psn, CNUAS_AETH_ACK_OK);
		return 0;
	}

	/* SEND_FIRST: reserve a recv WQE, latch its MR/offset
	 * into rx_msg so MIDDLE/LAST can keep writing.
	 */
	if (is_first) {
		struct cnuas_recv_pop pop;
		unsigned long lflags;

		if (!cnuas_qp_recv_peek(qp, &pop, &lflags)) {
			cnuas_send_ack(qp, psn,
					CNUAS_AETH_CODE_RNR |
					(qp->min_rnr_timer & 0x1f));
			return 0;
		}
		if (payload_len > pop.slot.length) {
			cnuas_qp_recv_bail(qp, &pop, lflags);
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			return 0;
		}
		ret = cnuas_mr_write(pop.slot.mr, pop.slot.mr_offset,
				      payload, payload_len);
		if (ret) {
			cnuas_qp_recv_bail(qp, &pop, lflags);
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			return 0;
		}

		/* Consume the WQE now; subsequent fragments use the
		 * cached MR/mr_offset/wr_id from rx_msg.  This
		 * matches IBA: the WQE is committed at FIRST.  A
		 * retransmitted FIRST is caught by the duplicate-PSN
		 * branch above and never reaches here.  The slot's MR
		 * reference moves into rx_msg and is released when the
		 * message completes or aborts.
		 */
		cnuas_rx_msg_reset(qp);
		qp->rx_msg.active = true;
		qp->rx_msg.is_send = true;
		qp->rx_msg.wants_imm = false;  /* set if LAST_IMM */
		qp->rx_msg.wr_id = pop.slot.wr_id;
		qp->rx_msg.mr = pop.slot.mr;
		qp->rx_msg.base_mr_offset = pop.slot.mr_offset;
		qp->rx_msg.expected_total = pop.slot.length;
		qp->rx_msg.received = payload_len;
		cnuas_qp_recv_commit(qp, &pop, lflags);
		qp->expected_psn = (psn + 1) & 0xffffff;

		if (ack_req)
			cnuas_send_ack(qp, psn, CNUAS_AETH_ACK_OK);
		return 0;
	}

	if (is_middle || is_last) {
		if (!qp->rx_msg.active || !qp->rx_msg.is_send) {
			cnuas_send_ack(qp, psn,
					CNUAS_AETH_NAK_OUT_OF_SEQ);
			cnuas_rx_msg_reset(qp);
			return 0;
		}
		if (qp->rx_msg.received + payload_len >
		    qp->rx_msg.expected_total) {
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			cnuas_rx_msg_reset(qp);
			return 0;
		}
		ret = cnuas_mr_write(qp->rx_msg.mr,
				      qp->rx_msg.base_mr_offset +
				      qp->rx_msg.received,
				      payload, payload_len);
		if (ret) {
			cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_RKEY);
			cnuas_rx_msg_reset(qp);
			return 0;
		}
		qp->rx_msg.received += payload_len;
		qp->expected_psn = (psn + 1) & 0xffffff;

		if (is_last) {
			cnuas_cq_add_entry(qp->recv_cq, qp->qp_num,
					    qp->rx_msg.wr_id,
					    qp->rx_msg.received,
					    IB_WC_SUCCESS,
					    wants_imm ?
					      IB_WC_RECV_RDMA_WITH_IMM
					      : IB_WC_RECV);
			cnuas_rx_msg_reset(qp);
		}

		if (ack_req)
			cnuas_send_ack(qp, psn, CNUAS_AETH_ACK_OK);
		return 0;
	}

	/* Unknown SEND/WRITE family opcode. */
	cnuas_send_ack(qp, psn, CNUAS_AETH_NAK_OUT_OF_SEQ);
	return 0;
}

/*
 * Responder side: an RDMA READ request arrived.  Parse the RETH,
 * look up the MR for rkey, generate the matching READ_RESP stream
 * back to the requester.
 *
 * Single-packet path only for now -- responses larger than one
 * MTU are split with READ_RESP_FIRST / MIDDLE / LAST chunks.
 * Picks a chunk size that fits inside CNUAS_MAX_FRAME minus
 * headers; for the common single-MR-pingpong / ib_read_lat case
 * this is one frame with opcode READ_RESP_ONLY.
 */
static void cnuas_rx_handle_read_req(struct cnuas_qp *qp,
				      const struct cnuas_bth *bth,
				      const u8 *payload, size_t payload_len)
{
	struct cnuas_dev *dev = qp->dev;
	const struct cnuas_reth *reth;
	struct cnuas_mr *mr;
	u64 va;
	u32 rkey;
	u32 dma_length;
	u32 req_psn;
	u32 sent;
	u64 mr_off;
	/* Per-fragment payload budget: cap at the requester's path
	 * MTU so READ_RESP frames fit inside what the requester told
	 * us it can handle, and never exceed the wire envelope.
	 */
	const u32 hdr_overhead = ETH_HLEN + sizeof(struct iphdr) +
				 sizeof(struct udphdr) +
				 CNUAS_BTH_LEN + CNUAS_ICRC_LEN;
	const u32 max_wire_chunk = CNUAS_MAX_FRAME - hdr_overhead;
	const u32 max_chunk = min_t(u32, qp->path_mtu_bytes, max_wire_chunk);

	if (payload_len < CNUAS_RETH_LEN)
		return;
	reth = (const struct cnuas_reth *)payload;
	va = cnuas_reth_get_va(reth);
	rkey = cnuas_reth_get_rkey(reth);
	dma_length = cnuas_reth_get_dma_length(reth);
	req_psn = cnuas_bth_get_psn(bth);

	mr = cnuas_mr_get_by_rkey(dev, rkey);
	if (!mr) {
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}
	/* Serving a peer's READ is a remote read of our region. */
	if (!cnuas_mr_allows(mr, IB_ACCESS_REMOTE_READ) ||
	    cnuas_mr_offset(mr, va, dma_length, &mr_off)) {
		cnuas_mr_put(mr);
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}

	/* Walk the requested range chunk-by-chunk, picking opcodes
	 * per IBA C9-?? : ONLY for single-frame, otherwise
	 * FIRST + N*MIDDLE + LAST.  PSN starts at req_psn and
	 * increments by one per response packet.
	 */
	sent = 0;
	while (sent < dma_length) {
		u32 chunk = min_t(u32, dma_length - sent, max_chunk);
		u8 opcode;
		u32 psn = (req_psn + sent / max_chunk) & 0xffffff;
		int ret;

		if (dma_length <= max_chunk) {
			opcode = CNUAS_OP_RC_RDMA_READ_RESP_ONLY;
		} else if (sent == 0) {
			opcode = CNUAS_OP_RC_RDMA_READ_RESP_FIRST;
		} else if (sent + chunk >= dma_length) {
			opcode = CNUAS_OP_RC_RDMA_READ_RESP_LAST;
		} else {
			opcode = CNUAS_OP_RC_RDMA_READ_RESP_MIDDLE;
		}

		ret = cnuas_send_read_resp(qp, opcode, psn, mr,
					    mr_off + sent, chunk);
		if (ret) {
			cnuas_mr_put(mr);
			cnuas_send_ack(qp, req_psn,
					CNUAS_AETH_NAK_RKEY);
			return;
		}
		sent += chunk;
	}

	cnuas_mr_put(mr);
}

/*
 * Requester side: an RDMA READ response arrived.  Find the
 * matching in-flight slot by PSN; copy the payload into the
 * landing buffer; on FIRST/MIDDLE just accumulate, on
 * LAST/ONLY post the completion and free the slot.
 *
 * The READ_RESP stream uses consecutive PSNs starting at the
 * READ_REQ's PSN; the requester-side slot is keyed by that
 * REQ PSN (slot->psn) so we look up via the small slot table
 * matching slot->psn against (resp_psn - chunks_already_seen).
 */
static void cnuas_rx_handle_read_resp(struct cnuas_qp *qp,
				       u8 opcode,
				       u32 resp_psn,
				       const u8 *payload, size_t payload_len)
{
	struct cnuas_read_inflight *slot = NULL;
	unsigned long flags;
	u32 i;
	int rc;
	bool last;
	u32 req_psn = 0;
	bool complete = false;
	enum ib_wc_status status = IB_WC_SUCCESS;

	last = (opcode == CNUAS_OP_RC_RDMA_READ_RESP_LAST ||
		opcode == CNUAS_OP_RC_RDMA_READ_RESP_ONLY);

	spin_lock_irqsave(&qp->read_inflight_lock, flags);
	/* RESP_ONLY / RESP_FIRST: resp_psn == slot->psn.
	 * RESP_MIDDLE / RESP_LAST: pick the slot whose received != 0
	 * (the in-progress READ).  At most one in-progress READ
	 * per inflight ladder because IBA requires READs complete
	 * in order on the wire.
	 */
	if (opcode == CNUAS_OP_RC_RDMA_READ_RESP_ONLY ||
	    opcode == CNUAS_OP_RC_RDMA_READ_RESP_FIRST) {
		u32 idx = resp_psn & qp->read_inflight_mask;
		struct cnuas_read_inflight *cand = &qp->read_inflight[idx];

		if (cand->valid && cand->psn == resp_psn)
			slot = cand;
	} else {
		for (i = 0; i <= qp->read_inflight_mask; i++) {
			struct cnuas_read_inflight *cand =
				&qp->read_inflight[i];

			if (cand->valid && cand->received > 0) {
				slot = cand;
				break;
			}
		}
	}
	if (!slot) {
		spin_unlock_irqrestore(&qp->read_inflight_lock, flags);
		return;
	}

	if (slot->received + payload_len > slot->length) {
		status = IB_WC_REM_OP_ERR;
		complete = true;
		goto finish;
	}

	rc = cnuas_mr_write(slot->mr, slot->mr_offset + slot->received,
			     payload, payload_len);
	if (rc) {
		status = IB_WC_REM_OP_ERR;
		complete = true;
		goto finish;
	}
	slot->received += payload_len;

	if (last)
		complete = true;

finish:
	if (complete) {
		req_psn = slot->psn;
		cnuas_read_inflight_clear(slot);
	}
	spin_unlock_irqrestore(&qp->read_inflight_lock, flags);

	if (complete) {
		/* The unacked READ_REQ already carries
		 * wc_opcode = IB_WC_RDMA_READ; absorb_ack generates
		 * the single user-visible completion.  Don't call
		 * cnuas_cq_add_entry here -- that would double-
		 * complete the WR and break perftest / libibverbs
		 * (ccnt advances twice per send).
		 *
		 * On remote-op error pass NAK so absorb_ack tags
		 * the CQE with IB_WC_REM_OP_ERR.
		 */
		u8 syn = (status == IB_WC_SUCCESS) ?
			 CNUAS_AETH_ACK_OK :
			 CNUAS_AETH_NAK_RKEY;
		cnuas_qp_absorb_ack(qp, req_psn, syn);
	}
}

/*
 * Responder side: an RC atomic request (CMP_SWAP or FETCH_ADD)
 * arrived.  Parse the AtomicETH, validate the rkey + 8-byte range
 * against the local MR, apply the atomic op to the umem-backed
 * memory under the requester's compare/swap or addend, and emit
 * an ATOMIC_ACK carrying the pre-image.
 *
 * The atomic itself is applied by cnuas_mr_atomic(), which uses a
 * real CPU atomic on a kmap of the target page for host MRs and a
 * lock-serialised read-modify-write for dma-buf peer MRs (BAR MMIO
 * has no CPU atomic).  IBA C9-104 requires the operation be atomic
 * with respect to concurrent accesses on the responder; see the
 * comment on cnuas_peer_atomic_lock for what that means for peer
 * memory.  Operand and target are both 8-byte aligned per IBA, the
 * requester is responsible for that alignment and we NAK_RKEY
 * otherwise.
 */
static void cnuas_rx_handle_atomic_req(struct cnuas_qp *qp,
					const struct cnuas_bth *bth,
					const u8 *payload, size_t payload_len)
{
	struct cnuas_dev *dev = qp->dev;
	const struct cnuas_atomic_eth *aeth_req;
	struct cnuas_mr *mr;
	u64 va, swap_or_add, compare, original = 0;
	u64 mr_off;
	u32 rkey, req_psn;
	u8 op = bth->opcode;
	int rc;

	if (payload_len < CNUAS_ATOMIC_ETH_LEN) {
		cnuas_send_ack(qp, cnuas_bth_get_psn(bth),
				CNUAS_AETH_NAK_RKEY);
		return;
	}
	aeth_req = (const struct cnuas_atomic_eth *)payload;
	va = cnuas_atomic_eth_get_va(aeth_req);
	rkey = cnuas_atomic_eth_get_rkey(aeth_req);
	swap_or_add = cnuas_atomic_eth_get_swap_or_add(aeth_req);
	compare = cnuas_atomic_eth_get_compare(aeth_req);
	req_psn = cnuas_bth_get_psn(bth);

	mr = cnuas_mr_get_by_rkey(dev, rkey);
	if (!mr) {
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}
	/* An RC atomic both reads and writes the region, so IBA wants
	 * REMOTE_ATOMIC specifically -- REMOTE_WRITE is not enough. */
	if (!cnuas_mr_allows(mr, IB_ACCESS_REMOTE_ATOMIC)) {
		cnuas_mr_put(mr);
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}
	/* 8-byte natural alignment per IBA C9-? . */
	if ((va & 7u) || cnuas_mr_offset(mr, va, sizeof(u64), &mr_off)) {
		cnuas_mr_put(mr);
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}

	rc = cnuas_mr_atomic(mr, mr_off,
			      op == CNUAS_OP_RC_CMP_AND_SWAP,
			      compare, swap_or_add, &original);
	cnuas_mr_put(mr);
	if (rc) {
		cnuas_send_ack(qp, req_psn, CNUAS_AETH_NAK_RKEY);
		return;
	}

	(void)cnuas_send_atomic_ack(qp, req_psn, original);
}

/*
 * Requester side: an ATOMIC_ACK arrived.  Look up the matching
 * inflight slot, copy the 8-byte pre-image from AtomicAckETH into
 * the local SGE, retire the unacked WR (absorb_ack generates the
 * IB_WC_COMP_SWAP / IB_WC_FETCH_ADD CQE based on the wc_opcode
 * that post_send stashed when enqueueing).
 */
static void cnuas_rx_handle_atomic_ack(struct cnuas_qp *qp,
					u32 ack_psn,
					const u8 *payload, size_t payload_len)
{
	const struct cnuas_aeth *aeth;
	const struct cnuas_atomic_ack_eth *aack;
	struct cnuas_read_inflight *slot;
	unsigned long flags;
	u32 idx;
	u8 syndrome;
	u64 original;
	struct cnuas_mr *mr = NULL;
	u64 mr_offset = 0;
	u32 req_psn = 0;
	bool found = false;

	if (payload_len < CNUAS_AETH_LEN + CNUAS_ATOMIC_ACK_ETH_LEN)
		return;
	aeth = (const struct cnuas_aeth *)payload;
	aack = (const struct cnuas_atomic_ack_eth *)
		(payload + CNUAS_AETH_LEN);
	syndrome = cnuas_aeth_get_syndrome(aeth);
	original = cnuas_atomic_ack_eth_get(aack);

	idx = ack_psn & qp->read_inflight_mask;
	spin_lock_irqsave(&qp->read_inflight_lock, flags);
	slot = &qp->read_inflight[idx];
	if (slot->valid && slot->psn == ack_psn &&
	    (slot->kind == CNUAS_INFLIGHT_ATOMIC_CMP_SWP ||
	     slot->kind == CNUAS_INFLIGHT_ATOMIC_FETCH_ADD)) {
		/* Take the slot's reference over rather than putting
		 * it: the landing copy below still needs the MR. */
		mr = slot->mr;
		slot->mr = NULL;
		mr_offset = slot->mr_offset;
		req_psn = slot->psn;
		slot->valid = false;
		slot->kind = CNUAS_INFLIGHT_NONE;
		found = true;
	}
	spin_unlock_irqrestore(&qp->read_inflight_lock, flags);

	if (!found)
		return;

	/* Deliver the pre-image into the requester's local SGE. */
	if (cnuas_mr_write(mr, mr_offset, &original, sizeof(original)))
		syndrome = CNUAS_AETH_NAK_RKEY;
	cnuas_mr_put(mr);

	/* absorb_ack retires the unacked entry and emits the
	 * IB_WC_COMP_SWAP / IB_WC_FETCH_ADD completion (wc_opcode
	 * was set at post_send time).  Use the request PSN, not the
	 * AETH MSN, so we match the right unacked entry.
	 */
	cnuas_qp_absorb_ack(qp, req_psn, syndrome);
}

/*
 * cnuasnic-ud-mcast: synthesize a 40-byte IBA Global Routing Header
 * into the first 40 bytes of the recv WQE so consumers (perftest
 * ud_pingpong, libibverbs samples) that expect IB_QPT_UD recv
 * buffers to be prefixed with a GRH see one.  In real RoCEv2 the
 * GRH is implicit (carried by the IPv4 header in the wire frame),
 * but the verbs API still requires the 40-byte slot in the user
 * buffer + IB_WC_GRH wc_flags.
 *
 * Layout per IBA §8.3 (IPv6 pseudo-header):
 *   bytes  0..3   : version(4) | tclass(8) | flow_label(20)
 *   bytes  4..7   : payload_len(16) | next_header(8) | hop_limit(8)
 *   bytes  8..23  : SGID (16) -- ::ffff:src_ipv4 for RoCEv2-v2
 *   bytes 24..39  : DGID (16) -- ::ffff:dst_ipv4
 */
static void cnuas_synth_grh(u8 *grh, __be32 src_ip, __be32 dst_ip,
			     u8 tos, u8 ttl, u16 payload_len)
{
	memset(grh, 0, 40);
	/* version=6, tclass=tos, flow=0 */
	grh[0] = (6u << 4) | ((tos >> 4) & 0xf);
	grh[1] = (tos & 0xf) << 4;
	grh[2] = 0;
	grh[3] = 0;
	put_unaligned_be16(payload_len, &grh[4]);
	grh[6] = IPPROTO_UDP;
	grh[7] = ttl ? ttl : 64;
	/* SGID = ::ffff:src_ip */
	grh[18] = 0xff;
	grh[19] = 0xff;
	memcpy(&grh[20], &src_ip, 4);
	/* DGID = ::ffff:dst_ip */
	grh[34] = 0xff;
	grh[35] = 0xff;
	memcpy(&grh[36], &dst_ip, 4);
}

/*
 * Resolve an IB multicast GID (mgid) to the matching destination
 * MAC per IBA/RoCEv2 mapping (RFC 4391 + RoCEv2 annex):
 *
 *   IPv6 mcast group ff0e:0000:0000:0000:0000:0000:xxxx:yyyy
 *     -> MAC 33:33:xx:xx:yy:yy
 *   IPv4-mapped IPv6 mcast ff0e::ffff:a.b.c.d (a in 224..239)
 *     -> MAC 01:00:5e:(b&0x7f):c:d
 *
 * We accept both forms because libibverbs / rdma-core consumers
 * use either depending on the address family they joined with.
 */
static void cnuas_mgid_to_mac(const union ib_gid *mgid, u8 *mac)
{
	const u8 *raw = mgid->raw;

	/* IPv4-mapped multicast: ::ffff:a.b.c.d with a in 224..239. */
	if (raw[10] == 0xff && raw[11] == 0xff &&
	    (raw[12] & 0xf0) == 0xe0) {
		mac[0] = 0x01;
		mac[1] = 0x00;
		mac[2] = 0x5e;
		mac[3] = raw[13] & 0x7f;
		mac[4] = raw[14];
		mac[5] = raw[15];
		return;
	}
	/* IPv6 multicast mapping (RFC 2464 §7). */
	mac[0] = 0x33;
	mac[1] = 0x33;
	mac[2] = raw[12];
	mac[3] = raw[13];
	mac[4] = raw[14];
	mac[5] = raw[15];
}

/*
 * UD RX path.  Handles a single inbound UD_SEND_ONLY[_IMM] frame
 * by looking up the destination QP (or fanning out via the mcast
 * attach list), validating Q_Key, prepending a synthesized GRH to
 * the consumer's recv buffer, and emitting an IB_WC_RECV
 * completion that carries the peer's QPN (DETH.src_qp) and
 * IB_WC_GRH.
 *
 * Called from cnuas_rocev2_rx after ICRC validation; caller holds
 * rcu_read_lock for the QP hash walk.  We do our own RCU walk for
 * the mcast fan-out list because it's keyed by mgid->mac rather
 * than by qp_num.
 */
static void cnuas_rx_deliver_ud(struct cnuas_qp *qp,
				 const u8 *payload, size_t payload_len,
				 u32 src_qp_num, __be32 src_ip,
				 __be32 dst_ip, u8 tos, u8 ttl,
				 bool wants_imm)
{
	struct cnuas_recv_pop pop;
	unsigned long lflags;
	u8 grh[40];
	int ret;

	if (!cnuas_qp_recv_peek(qp, &pop, &lflags))
		return;	/* UD has no RNR; just drop. */

	/* UD recv buffer must hold 40-byte GRH + payload. */
	if (pop.slot.length < 40 + payload_len) {
		cnuas_qp_recv_bail(qp, &pop, lflags);
		return;
	}

	cnuas_synth_grh(grh, src_ip, dst_ip, tos, ttl,
			 (u16)payload_len);

	ret = cnuas_mr_write(pop.slot.mr, pop.slot.mr_offset, grh, 40);
	if (!ret && payload_len)
		ret = cnuas_mr_write(pop.slot.mr, pop.slot.mr_offset + 40,
				      payload, payload_len);
	if (ret) {
		cnuas_qp_recv_bail(qp, &pop, lflags);
		return;
	}

	cnuas_cq_add_entry_full(qp->recv_cq, qp->qp_num,
				 pop.slot.wr_id, (u32)payload_len,
				 IB_WC_SUCCESS,
				 wants_imm ? IB_WC_RECV_RDMA_WITH_IMM
					   : IB_WC_RECV,
				 IB_WC_GRH, src_qp_num);
	/* Takes ownership of the slot's MR reference. */
	cnuas_qp_recv_commit(qp, &pop, lflags);
	cnuas_mr_put(pop.slot.mr);
}

static void cnuas_rx_handle_ud(struct cnuas_dev *dev,
				const struct sk_buff *skb,
				const struct cnuas_bth *bth,
				const u8 *payload, size_t payload_len,
				bool native_ib)
{
	const struct ethhdr *eth = NULL;
	const struct iphdr *iph = NULL;
	const struct cnuas_deth *deth;
	u32 dqpn, src_qp, qkey;
	bool wants_imm = (bth->opcode == CNUAS_OP_UD_SEND_ONLY_IMM);
	size_t deth_off;
	__be32 src_ip = 0, dst_ip = 0;
	u8 tos = 0, ttl = 0;

	if (payload_len < CNUAS_DETH_LEN)
		return;
	deth_off = 0;
	deth = (const struct cnuas_deth *)payload;
	payload += CNUAS_DETH_LEN;
	payload_len -= CNUAS_DETH_LEN;

	dqpn = cnuas_bth_get_dqpn(bth);
	src_qp = cnuas_deth_get_src_qp(deth);
	qkey = cnuas_deth_get_qkey(deth);

	/* Native-IB frames start with LRH (no Ethernet/IP) so the
	 * eth/iph pointers are meaningless; the synthesized GRH the
	 * consumer sees has zero src/dst -- harmless for SMI/GSI
	 * MADs which carry their own routing in the SMP header.  See
	 * I5e (in-switch SM).
	 */
	if (!native_ib) {
		eth = (const struct ethhdr *)skb->data;
		iph = (const struct iphdr *)(skb->data + ETH_HLEN);
		src_ip = iph->saddr;
		dst_ip = iph->daddr;
		tos    = iph->tos;
		ttl    = iph->ttl;
	}

	(void)deth_off;

	/* Multicast fan-out: dqpn == 0xffffff and the eth dst MAC is
	 * a group MAC; walk dev->mcast_list under RCU and deliver to
	 * every QP whose stored dmac matches.  Unicast UD takes the
	 * else branch and goes through the per-QP hash.
	 * Multicast is RoCEv2-only (mac lookup); skip on native IB.
	 */
	if (!native_ib && dqpn == CNUAS_UD_MCAST_DQPN
	    && (eth->h_dest[0] & 1)) {
		struct cnuas_mcast *m;

		rcu_read_lock();
		list_for_each_entry_rcu(m, &dev->mcast_list, node) {
			struct cnuas_qp *cur;
			struct hlist_head *bucket;

			if (memcmp(m->dmac, eth->h_dest, ETH_ALEN) != 0)
				continue;

			bucket = &dev->qp_hash[m->qp_num &
					       CNUAS_QP_HASH_MASK];
			hlist_for_each_entry_rcu(cur, bucket, hash_node) {
				if (cur->qp_num != m->qp_num)
					continue;
				if (cur->qp_type != IB_QPT_UD)
					break;
				if (cur->state != CNUAS_QP_STATE_RTR &&
				    cur->state != CNUAS_QP_STATE_RTS)
					break;
				if (cur->qkey && qkey != cur->qkey)
					break;
				cnuas_rx_deliver_ud(cur, payload,
						     payload_len, src_qp,
						     src_ip, dst_ip,
						     tos, ttl,
						     wants_imm);
				break;
			}
		}
		rcu_read_unlock();
		return;
	}

	/* Unicast UD: walk the standard qp hash.  SMI (QPN 0) and
	 * GSI (QPN 1) flow here too -- ib_core creates them as
	 * QPT_SMI / QPT_GSI, not QPT_UD, so the type filter accepts
	 * both.  Q_Key is enforced for UD only; SMI/GSI carry
	 * fixed-magic q_keys that ib_core sets per IBA. */
	rcu_read_lock();
	{
		struct cnuas_qp *cur;
		struct hlist_head *bucket =
			&dev->qp_hash[dqpn & CNUAS_QP_HASH_MASK];

		hlist_for_each_entry_rcu(cur, bucket, hash_node) {
			if (cur->qp_num != dqpn)
				continue;
			if (cur->qp_type != IB_QPT_UD &&
			    cur->qp_type != IB_QPT_SMI &&
			    cur->qp_type != IB_QPT_GSI)
				break;
			if (cur->state != CNUAS_QP_STATE_RTR &&
			    cur->state != CNUAS_QP_STATE_RTS)
				break;
			if (cur->qp_type == IB_QPT_UD &&
			    cur->qkey && qkey != cur->qkey)
				break;
			cnuas_rx_deliver_ud(cur, payload, payload_len,
					     src_qp, src_ip, dst_ip,
					     tos, ttl, wants_imm);
			break;
		}
	}
	rcu_read_unlock();
}

/*
 * UD multicast verbs.  attach_mcast adds a (qp, mgid) binding to
 * the per-device mcast_list; detach_mcast removes a matching
 * entry.  destroy_qp sweeps any stale bindings to keep RX fan-out
 * from dereferencing a freed QP.
 */
static int cnuas_attach_mcast(struct ib_qp *ibqp, union ib_gid *gid,
			       u16 lid)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	struct cnuas_dev *dev = qp->dev;
	struct cnuas_mcast *m;
	unsigned long flags;

	(void)lid;	/* RoCEv2 has no LID-routed mcast. */

	if (qp->qp_type != IB_QPT_UD)
		return -EINVAL;

	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!m)
		return -ENOMEM;
	m->qp_num = qp->qp_num;
	m->mgid = *gid;
	cnuas_mgid_to_mac(gid, m->dmac);

	spin_lock_irqsave(&dev->mcast_lock, flags);
	list_add_rcu(&m->node, &dev->mcast_list);
	spin_unlock_irqrestore(&dev->mcast_lock, flags);
	return 0;
}

static int cnuas_detach_mcast(struct ib_qp *ibqp, union ib_gid *gid,
			       u16 lid)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	struct cnuas_dev *dev = qp->dev;
	struct cnuas_mcast *m, *found = NULL;
	unsigned long flags;

	(void)lid;
	if (qp->qp_type != IB_QPT_UD)
		return -EINVAL;

	spin_lock_irqsave(&dev->mcast_lock, flags);
	list_for_each_entry(m, &dev->mcast_list, node) {
		if (m->qp_num != qp->qp_num)
			continue;
		if (memcmp(&m->mgid, gid, sizeof(*gid)) != 0)
			continue;
		list_del_rcu(&m->node);
		found = m;
		break;
	}
	spin_unlock_irqrestore(&dev->mcast_lock, flags);

	if (!found)
		return -ENOENT;
	kfree_rcu(found, rcu);
	return 0;
}

/* Sweep any (qp, *) bindings on destroy_qp so a late RX fan-out
 * can't follow m->qp_num back into a freed QP.
 */
static void cnuas_mcast_sweep_qp(struct cnuas_qp *qp)
{
	struct cnuas_dev *dev = qp->dev;
	struct cnuas_mcast *m, *n;
	unsigned long flags;
	LIST_HEAD(victims);

	spin_lock_irqsave(&dev->mcast_lock, flags);
	list_for_each_entry_safe(m, n, &dev->mcast_list, node) {
		if (m->qp_num == qp->qp_num) {
			list_del_rcu(&m->node);
			list_add(&m->node, &victims);
		}
	}
	spin_unlock_irqrestore(&dev->mcast_lock, flags);

	list_for_each_entry_safe(m, n, &victims, node) {
		list_del(&m->node);
		kfree_rcu(m, rcu);
	}
}

/*
 * IB-LRH frame detector (Phase I6 of cnuasnic-ib).
 *
 * Returns true if @skb looks like a native-IB packet (starts with
 * a plausible 8-byte LRH).  Mirrors the heuristic from the switch-
 * side classify_frame() so kernel and switch agree on what is an
 * IB frame.
 *
 * Required by the notifier dispatch in cnuas_rocev2_rx: when our
 * port is in IB mode the wire bytes are LRH+BTH+... and there is
 * no Ethernet header, so the existing l3_proto/l4_dport_be event
 * fields are both zero.  We sniff the first 8 bytes ourselves.
 */
static bool cnuas_skb_looks_like_ib(const struct sk_buff *skb)
{
	const struct cnuas_lrh *lrh;
	u8 lnh, lver;
	size_t pktlen_bytes;

	if (skb->len < CNUAS_LRH_LEN + CNUAS_BTH_LEN + CNUAS_ICRC_LEN
		     + CNUAS_VCRC_LEN)
		return false;

	lrh = (const struct cnuas_lrh *)skb->data;
	lver = cnuas_lrh_get_lver(lrh);
	lnh  = cnuas_lrh_get_lnh(lrh);

	if (lver != 0)
		return false;
	/* Only LNH=BTH (no GRH) or LNH=GRH (GRH+BTH) are interesting
	 * to us.  RAW and IP are exotic / unused in the educational
	 * gate.
	 */
	if (lnh != CNUAS_LNH_BTH && lnh != CNUAS_LNH_GRH)
		return false;

	pktlen_bytes = cnuas_lrh_get_pktlen_bytes(lrh);
	/* pktlen excludes VCRC, so the wire frame is pktlen + 2.
	 * Allow 2x slack on either side so a slightly off LRH still
	 * gets classified (the per-handler code will drop it cleanly
	 * if the lengths don't add up).
	 */
	if (pktlen_bytes < CNUAS_LRH_LEN + CNUAS_BTH_LEN)
		return false;
	if (pktlen_bytes > skb->len * 2 || pktlen_bytes < skb->len / 2)
		return false;

	return true;
}

/*
 * RX dispatch for a native-IB frame.  Identical control flow to
 * the RoCEv2 path (Ethernet branch below) once we have computed
 * the BTH offset, payload pointer and length, dqpn, psn, opcode.
 *
 * Caller (cnuas_rocev2_rx) has confirmed cnuas_skb_looks_like_ib
 * is true and owns the skb (will dev_kfree_skb_any on return).
 */
static int cnuas_ib_rx_dispatch(struct cnuas_dev *dev,
				 struct sk_buff *skb)
{
	const struct cnuas_lrh *lrh;
	const struct cnuas_bth *bth;
	struct cnuas_qp *qp;
	size_t bth_off;
	size_t pktlen_bytes;	/* LRH..end excluding VCRC */
	size_t payload_off, payload_len;
	const void *payload;
	u32 dqpn, psn;
	u8 opcode, lnh, padcnt;

	lrh = (const struct cnuas_lrh *)skb->data;
	lnh = cnuas_lrh_get_lnh(lrh);
	pktlen_bytes = cnuas_lrh_get_pktlen_bytes(lrh);

	/* Anchor BTH after LRH (+ optional GRH).  We do not parse
	 * GRH at this point (RoCEv2 path also skips it -- ib_core
	 * RC traffic between two Cnuas endpoints in the same
	 * "subnet" never produces a GRH-bearing frame).
	 */
	bth_off = CNUAS_LRH_LEN;
	if (lnh == CNUAS_LNH_GRH) {
		if (pktlen_bytes < CNUAS_LRH_LEN + CNUAS_GRH_LEN
				 + CNUAS_BTH_LEN)
			return NOTIFY_DONE;
		bth_off += CNUAS_GRH_LEN;
	}
	if (bth_off + CNUAS_BTH_LEN + CNUAS_ICRC_LEN > pktlen_bytes)
		return NOTIFY_DONE;

	/* Accept frames addressed to our LID OR the permissive LID
	 * (0xffff, IB_LID_PERMISSIVE).  Permissive is used by SM
	 * directed-route SMPs before a LID has been assigned -- if we
	 * dropped it we could never receive the very probe that's
	 * about to give us our LID.  See I5e (in-switch SM).
	 */
	{
		u16 dlid = cnuas_lrh_get_dlid(lrh);
		if (dlid != dev->lid && dlid != 0xffff)
			return NOTIFY_DONE;
	}

	bth = (const struct cnuas_bth *)(skb->data + bth_off);
	dqpn = cnuas_bth_get_dqpn(bth);
	psn = cnuas_bth_get_psn(bth);
	opcode = bth->opcode;
	padcnt = cnuas_bth_get_padcnt(bth);

	payload_off = bth_off + CNUAS_BTH_LEN;
	payload_len = pktlen_bytes - bth_off - CNUAS_BTH_LEN
		    - CNUAS_ICRC_LEN - padcnt;
	if (payload_off + payload_len + CNUAS_ICRC_LEN > skb->len)
		return NOTIFY_DONE;
	payload = skb->data + payload_off;

	/* ICRC validation: same legacy-compat policy as the RoCEv2
	 * path -- frames carrying icrc==0 (which is what our TX
	 * builder emits today) are accepted.  Computing real native-
	 * IB ICRC + validating it is a follow-up.
	 */

	/* UD on IB still flows through the same UD dispatcher,
	 * because UD's recv state machine is fabric-independent
	 * once it sees a BTH+DETH pair.  Untested in I6 because
	 * the gate uses RC; left wired so the I7 test can extend
	 * to UD without re-touching this dispatcher.
	 */
	if (cnuas_op_is_ud_send(opcode)) {
		cnuas_rx_handle_ud(dev, skb, bth, payload, payload_len,
				    /*native_ib=*/true);
		return NOTIFY_STOP;
	}

	rcu_read_lock();
	qp = NULL;
	{
		struct cnuas_qp *cur;
		struct hlist_head *bucket =
			&dev->qp_hash[dqpn & CNUAS_QP_HASH_MASK];

		hlist_for_each_entry_rcu(cur, bucket, hash_node) {
			if (cur->qp_num == dqpn) {
				qp = cur;
				break;
			}
		}
	}
	if (!qp) {
		rcu_read_unlock();
		return NOTIFY_DONE;
	}
	if (qp->state != CNUAS_QP_STATE_RTR &&
	    qp->state != CNUAS_QP_STATE_RTS) {
		rcu_read_unlock();
		return NOTIFY_DONE;
	}

	if (opcode == CNUAS_OP_RC_ACK) {
		cnuas_rx_handle_ack(qp, bth, payload, payload_len);
	} else if (opcode == CNUAS_OP_RC_RDMA_READ_REQ) {
		cnuas_rx_handle_read_req(qp, bth, payload, payload_len);
	} else if (cnuas_op_is_read_resp(opcode)) {
		cnuas_rx_handle_read_resp(qp, opcode, psn, payload,
					   payload_len);
	} else if (cnuas_op_is_atomic_req(opcode)) {
		cnuas_rx_handle_atomic_req(qp, bth, payload, payload_len);
	} else if (opcode == CNUAS_OP_RC_ATOMIC_ACK) {
		cnuas_rx_handle_atomic_ack(qp, psn, payload, payload_len);
	} else if (cnuas_op_is_send(opcode) || cnuas_op_is_write(opcode)) {
		cnuas_rx_handle_data(qp, bth, payload, payload_len, psn);
	}
	rcu_read_unlock();
	return NOTIFY_STOP;
}

static int cnuas_rocev2_rx(struct notifier_block *nb,
			    unsigned long val, void *p)
{
	struct cnuas_rx_event *ev = p;
	struct cnuas_dev *dev;
	struct sk_buff *skb;
	const struct iphdr *iph;
	const struct udphdr *udph;
	const struct cnuas_bth *bth;
	struct cnuas_qp *qp;
	size_t l3, l4, bth_off, payload_off, payload_len;
	size_t udp_payload, ip_total, total_min;
	u32 dqpn, psn;
	const void *payload;
	u8 opcode;

	(void)val;
	(void)nb;

	if (!ev || !ev->skb)
		return NOTIFY_DONE;

	skb = ev->skb;
	dev = cnuas_dev_get();
	if (!dev)
		return NOTIFY_DONE;

	/* Native-IB branch (Phase I6 of cnuasnic-ib).  The cnuas_net
	 * classifier only inspects Ethernet frames so IB-LRH frames
	 * arrive with l3_proto=0, l4_dport_be=0.  We sniff the
	 * first 8 bytes ourselves to spot a plausible LRH and take
	 * the IB dispatch path before the RoCEv2 IPv4/UDP parser.
	 */
	if (cnuas_skb_looks_like_ib(skb)) {
		int rc = cnuas_ib_rx_dispatch(dev, skb);

		if (rc == NOTIFY_STOP) {
			dev_kfree_skb_any(skb);
			ev->consumed = 1;
			return NOTIFY_STOP;
		}
		/* IB-looking but undeliverable (bad DLID, unknown QP,
		 * etc).  Drop -- there is no Linux IP stack consumer
		 * that wants raw LRH bytes.
		 */
		dev_kfree_skb_any(skb);
		ev->consumed = 1;
		return NOTIFY_STOP;
	}

	/* RoCEv2 branch -- requires UDP/4791. */
	if (ev->l3_proto != IPPROTO_UDP)
		return NOTIFY_DONE;
	if (ev->l4_dport_be != htons(CNUAS_ROCE_UDP_DPORT))
		return NOTIFY_DONE;

	total_min = ETH_HLEN + sizeof(*iph) + sizeof(*udph) +
		    CNUAS_BTH_LEN + CNUAS_ICRC_LEN;
	if (skb->len < total_min)
		return NOTIFY_DONE;

	iph = (const struct iphdr *)(skb->data + ETH_HLEN);
	if (iph->version != 4 || iph->ihl < 5)
		return NOTIFY_DONE;

	l3 = ETH_HLEN;
	l4 = l3 + ((size_t)iph->ihl) * 4;
	if (l4 + sizeof(*udph) + CNUAS_BTH_LEN + CNUAS_ICRC_LEN > skb->len)
		return NOTIFY_DONE;

	udph = (const struct udphdr *)(skb->data + l4);
	udp_payload = ntohs(udph->len);
	if (udp_payload < sizeof(*udph) + CNUAS_BTH_LEN + CNUAS_ICRC_LEN)
		return NOTIFY_DONE;
	ip_total = ntohs(iph->tot_len);
	if (ip_total > skb->len - l3)
		return NOTIFY_DONE;

	bth_off = l4 + sizeof(*udph);
	bth = (const struct cnuas_bth *)(skb->data + bth_off);

	dqpn = cnuas_bth_get_dqpn(bth);
	psn = cnuas_bth_get_psn(bth);
	opcode = bth->opcode;

	payload_off = bth_off + CNUAS_BTH_LEN;
	payload_len = udp_payload - sizeof(*udph) - CNUAS_BTH_LEN
		      - CNUAS_ICRC_LEN
		      - cnuas_bth_get_padcnt(bth);
	if (payload_off + payload_len > skb->len)
		return NOTIFY_DONE;
	payload = skb->data + payload_off;

	/* ICRC validation (cnuasnic-icrc): protects every RC datapath
	 * frame against in-flight corruption introduced by the
	 * userspace switch (eg a buggy classifier rewriting a
	 * header).  Frames produced before this commit shipped
	 * with icrc==0; cnuas_validate_icrc accepts that as
	 * legacy-compat so we don't break interop with older
	 * peer kernels still in the field.
	 */
	if (!cnuas_validate_icrc(skb, l3, l4, bth_off,
				  payload_off + payload_len,
				  payload_len)) {
		atomic64_inc(&dev->icrc_drops);
		pr_warn_ratelimited("cnuas_ib: ICRC mismatch dropping frame op=0x%x psn=0x%x\n",
				    opcode, psn);
		goto drop;
	}

	/* UD has its own dispatcher that does QP lookup AND optional
	 * multicast fan-out internally (the well-known mcast dqpn
	 * 0xffffff matches no real QP -- we resolve via the per-dev
	 * mcast_list instead).  Branch off before the unicast QP
	 * lookup below.
	 */
	if (cnuas_op_is_ud_send(opcode)) {
		cnuas_rx_handle_ud(dev, skb, bth, payload, payload_len,
				    /*native_ib=*/false);
		dev_kfree_skb_any(skb);
		ev->consumed = 1;
		return NOTIFY_STOP;
	}

	rcu_read_lock();
	qp = NULL;
	{
		struct cnuas_qp *cur;
		struct hlist_head *bucket =
			&dev->qp_hash[dqpn & CNUAS_QP_HASH_MASK];

		hlist_for_each_entry_rcu(cur, bucket, hash_node) {
			if (cur->qp_num == dqpn) {
				qp = cur;
				break;
			}
		}
	}
	if (!qp) {
		rcu_read_unlock();
		goto drop;
	}
	if (qp->state != CNUAS_QP_STATE_RTR &&
	    qp->state != CNUAS_QP_STATE_RTS) {
		rcu_read_unlock();
		goto drop;
	}

	if (opcode == CNUAS_OP_RC_ACK) {
		cnuas_rx_handle_ack(qp, bth, payload, payload_len);
	} else if (opcode == CNUAS_OP_RC_RDMA_READ_REQ) {
		cnuas_rx_handle_read_req(qp, bth, payload, payload_len);
	} else if (cnuas_op_is_read_resp(opcode)) {
		cnuas_rx_handle_read_resp(qp, opcode, psn, payload,
					   payload_len);
	} else if (cnuas_op_is_atomic_req(opcode)) {
		cnuas_rx_handle_atomic_req(qp, bth, payload, payload_len);
	} else if (opcode == CNUAS_OP_RC_ATOMIC_ACK) {
		cnuas_rx_handle_atomic_ack(qp, psn, payload, payload_len);
	} else if (cnuas_op_is_send(opcode) || cnuas_op_is_write(opcode)) {
		cnuas_rx_handle_data(qp, bth, payload, payload_len, psn);
	} else {
		/* Unknown opcode: drop silently for now. */
	}
	rcu_read_unlock();

	dev_kfree_skb_any(skb);
	ev->consumed = 1;
	return NOTIFY_STOP;

drop:
	dev_kfree_skb_any(skb);
	ev->consumed = 1;
	return NOTIFY_STOP;
}

static struct notifier_block cnuas_rocev2_rx_nb = {
	.notifier_call = cnuas_rocev2_rx,
};

static struct cnuas_mr *cnuas_mr_alloc(struct cnuas_dev *dev,
					enum cnuas_mr_kind kind,
					u64 iova, u64 length, int access)
{
	struct cnuas_mr *mr;

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr)
		return NULL;

	kref_init(&mr->ref);
	INIT_WORK(&mr->release_work, cnuas_mr_release_work);
	mr->dev = dev;
	mr->kind = kind;
	mr->iova = iova;
	mr->length = length;
	mr->access_flags = access;
	return mr;
}

/*
 * Publish an MR under a stable 32-bit key.
 *
 * The key is an index allocated from the dev-wide xarray so the RX
 * path can recover the MR from an sge->lkey or a RETH rkey without
 * ever casting a kernel pointer through a u32 (which truncates on
 * 64-bit).  Index 0 is reserved so the wire-level "lkey == 0"
 * sentinel stays unused.
 */
static int cnuas_mr_publish(struct cnuas_dev *dev, struct cnuas_mr *mr)
{
	u32 key;
	int ret;

	ret = xa_alloc(&dev->mr_xa, &key, mr, XA_LIMIT(1, U32_MAX),
		       GFP_KERNEL);
	if (ret)
		return ret;

	mr->lkey = key;
	mr->rkey = key;
	mr->ibmr.lkey = key;
	mr->ibmr.rkey = key;
	return 0;
}

static struct ib_mr *cnuas_reg_user_mr(struct ib_pd *ibpd, u64 start,
					u64 length, u64 virt_addr,
					int access, struct ib_dmah *dmah,
					struct ib_udata *udata)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibpd->device);
	struct cnuas_mr *mr;
	struct ib_umem *umem;
	int ret;

	if (dmah)
		return ERR_PTR(-EOPNOTSUPP);

	mr = cnuas_mr_alloc(dev, CNUAS_MR_UMEM, virt_addr, length, access);
	if (!mr)
		return ERR_PTR(-ENOMEM);

	umem = ib_umem_get(ibpd->device, start, length, access);
	if (IS_ERR(umem)) {
		kfree(mr);
		return ERR_CAST(umem);
	}
	mr->umem = umem;

	ret = cnuas_mr_publish(dev, mr);
	if (ret) {
		ib_umem_release(umem);
		kfree(mr);
		return ERR_PTR(ret);
	}

	return &mr->ibmr;
}

/*
 * dma-buf memory region (cnuasnic-peermem).
 *
 * This is the importer half of the Cnuas peer-memory path.  The
 * exporter is CnuasGPU's CNUASGPU_IOC_EXPORT_DMABUF, which hands out
 * a dma-buf over a window of the GPU's PCI BAR1; userspace passes
 * that fd straight to ibv_reg_dmabuf_mr(), and the uverbs core
 * lands here through UVERBS_METHOD_REG_DMABUF_MR.
 *
 * Note what this is NOT: it is not the out-of-tree
 * ib_register_peer_memory_client interface that nvidia-peermem
 * implements.  The pinned Cnuas kernel already carries
 * ib_device_ops.reg_user_mr_dmabuf, so peer memory arrives through
 * the standard verbs surface with no side-channel registration API
 * and no GPL-symbol shim.
 *
 * CnuasNIC is a software RNIC: there is no hardware engine to feed a
 * scatter list to, and the CPU has to touch the bytes.  So instead of
 * ib_umem_dmabuf_get_pinned() + a DMA mapping of the BAR, we vmap the
 * dma-buf for the MR's lifetime and route every access through the
 * iosys_map the exporter handed back.  Because that map is tagged
 * is_iomem, cnuas_mr_read()/cnuas_mr_write() compile down to
 * memcpy_fromio/toio and the BAR is never treated as ordinary RAM.
 */
static struct ib_mr *cnuas_reg_user_mr_dmabuf(struct ib_pd *ibpd, u64 offset,
					       u64 length, u64 virt_addr,
					       int fd, int access,
					       struct ib_dmah *dmah,
					       struct uverbs_attr_bundle *attrs)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibpd->device);
	struct cnuas_mr *mr;
	struct dma_buf *dmabuf;
	u64 end;
	int ret;

	if (dmah)
		return ERR_PTR(-EOPNOTSUPP);
	if (!length)
		return ERR_PTR(-EINVAL);
	/* The uverbs core already rejects a page-offset mismatch
	 * between offset and iova; re-check the arithmetic that is
	 * ours to get wrong. */
	if (check_add_overflow(offset, length, &end))
		return ERR_PTR(-EINVAL);
	if (check_add_overflow(virt_addr, length, &end))
		return ERR_PTR(-EINVAL);
	if ((offset & ~PAGE_MASK) != (virt_addr & ~PAGE_MASK))
		return ERR_PTR(-EINVAL);

	dmabuf = dma_buf_get(fd);
	if (IS_ERR(dmabuf))
		return ERR_CAST(dmabuf);	/* -EINVAL on a wrong fd type */

	if (offset + length > dmabuf->size) {
		ret = -EINVAL;
		goto err_put_dmabuf;
	}

	mr = cnuas_mr_alloc(dev, CNUAS_MR_DMABUF, virt_addr, length, access);
	if (!mr) {
		ret = -ENOMEM;
		goto err_put_dmabuf;
	}
	mr->dmabuf = dmabuf;
	mr->dmabuf_offset = offset;

	/* Held for the MR's lifetime: a software RNIC copies on every
	 * WQE and cannot afford to establish the mapping per packet,
	 * and re-vmapping under the RX softirq is not possible anyway
	 * (dma_buf_vmap sleeps). */
	ret = dma_buf_vmap_unlocked(dmabuf, &mr->map);
	if (ret)
		goto err_free_mr;
	mr->vmapped = true;

	/*
	 * Announce CPU access for the whole registration, and use the
	 * answer as an access-control probe.
	 *
	 * For a BAR exporter this is bookkeeping, but a host-memory
	 * exporter needs it to know its pages are being touched by the
	 * CPU rather than by a device, and dropping it would make this
	 * driver correct only against Cnuas's own exporter.
	 *
	 * A refusal in the writing direction is meaningful: it is how
	 * an exporter declares a read-only window, since dma-buf has
	 * no read-only vmap.  Fall back to DMA_FROM_DEVICE and, if
	 * that is accepted, treat the region as read-only rather than
	 * silently writing through a mapping the exporter told us not
	 * to write.  An exporter that implements neither callback
	 * accepts both and is unconstrained, which is correct.
	 */
	ret = dma_buf_begin_cpu_access(dmabuf, DMA_BIDIRECTIONAL);
	if (!ret) {
		mr->cpu_access = true;
		mr->cpu_dir = DMA_BIDIRECTIONAL;
	} else if (ret == -EPERM || ret == -EACCES) {
		if (!dma_buf_begin_cpu_access(dmabuf, DMA_FROM_DEVICE)) {
			mr->cpu_access = true;
			mr->cpu_dir = DMA_FROM_DEVICE;
		}
		mr->read_only = true;
	}

	if (mr->read_only &&
	    (access & (IB_ACCESS_LOCAL_WRITE | IB_ACCESS_REMOTE_WRITE |
		       IB_ACCESS_REMOTE_ATOMIC))) {
		ret = -EPERM;
		goto err_teardown;
	}

	ret = cnuas_mr_publish(dev, mr);
	if (ret)
		goto err_teardown;

	return &mr->ibmr;

err_teardown:
	cnuas_mr_backing_teardown(mr);	/* drops the dma_buf reference */
	kfree(mr);
	return ERR_PTR(ret);
err_free_mr:
	mr->dmabuf = NULL;
	kfree(mr);
err_put_dmabuf:
	dma_buf_put(dmabuf);
	return ERR_PTR(ret);
}

static int cnuas_dereg_mr(struct ib_mr *ibmr, struct ib_udata *udata)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibmr->device);
	struct cnuas_mr *mr = to_cnuas_mr(ibmr);

	/*
	 * Unpublish first so no new lookup can find the key, then drop
	 * the consumer's reference.  Posted receive WQEs and in-flight
	 * READ/atomic slots may still hold references; the backing --
	 * umem pin or dma-buf vmap -- goes away when the last of them
	 * drains, which is what keeps a dereg racing the RX path from
	 * being a use-after-free.
	 */
	xa_erase(&dev->mr_xa, mr->lkey);
	cnuas_mr_put(mr);
	return 0;
}

static int cnuas_get_port_immutable(struct ib_device *ibdev, u32 port_num,
				     struct ib_port_immutable *immutable)
{
	enum rdma_link_layer ll = cnuas_port_link_layer(port_num);

	immutable->pkey_tbl_len = 1;
	immutable->max_mad_size = IB_MGMT_MAD_SIZE;

	if (ll == IB_LINK_LAYER_INFINIBAND) {
		/*
		 * Native IB port.  Advertise IBA + IB-SA so MAD-based
		 * subnet management code paths attach, and IB Connection
		 * Manager works for native-IB consumers.  No RoCE flag;
		 * ib_core will skip the netdev-driven GID-table refresh
		 * for this port and rely on cnuas_query_gid() for the
		 * single fe80:: link-local GID we synthesise.
		 *
		 * gid_tbl_len = 1 for IB ports: ib_core walks the entire
		 * table at register time calling query_gid() for each
		 * index, and a single-entry table is enough for native
		 * IB (no per-IP GIDs the way RoCE has).  Asking for the
		 * RoCE-style 1024 entries here causes index >= 1 to
		 * return -EINVAL during P_Key/GID cache setup and
		 * ib_register_device fails with -EINVAL.
		 */
		immutable->gid_tbl_len = 1;
		immutable->core_cap_flags = RDMA_CORE_PORT_IBA_IB
					  | RDMA_CORE_CAP_IB_MAD
					  | RDMA_CORE_CAP_IB_SMI
					  | RDMA_CORE_CAP_IB_CM
					  | RDMA_CORE_CAP_IB_SA
					  | RDMA_CORE_CAP_AF_IB;
	} else {
		/*
		 * Ethernet port: RoCEv2-over-UDP encapsulation.  Without
		 * netdev binding the native-IB GID table would stay
		 * empty; with it, ib_core auto-populates RoCE GIDs from
		 * the bound netdev's IP addresses.
		 */
		immutable->gid_tbl_len = CNUAS_GID_TBL_LEN;
		immutable->core_cap_flags = RDMA_CORE_PORT_IBA_ROCE_UDP_ENCAP;
	}

	return 0;
}

static const struct ib_device_ops cnuas_ib_ops = {
	.owner = THIS_MODULE,
	.driver_id = RDMA_DRIVER_CNUAS,
	.uverbs_abi_ver = CNUAS_ABI_VERSION,

	.query_device = cnuas_query_device,
	.query_port = cnuas_query_port,
	.query_gid = cnuas_query_gid,
	.query_pkey = cnuas_query_pkey,
	.get_link_layer = cnuas_get_link_layer,
	.get_port_immutable = cnuas_get_port_immutable,

	/* MAD subsystem (Phase I5a).  Stub responder; per-attribute
	 * GET handlers land in I5b. */
	.process_mad = cnuas_process_mad,

	.alloc_ucontext = cnuas_alloc_ucontext,
	.dealloc_ucontext = cnuas_dealloc_ucontext,

	.alloc_pd = cnuas_alloc_pd,
	.dealloc_pd = cnuas_dealloc_pd,

	.create_ah = cnuas_create_ah,
	.create_user_ah = cnuas_create_ah,
	.destroy_ah = cnuas_destroy_ah,

	.create_qp = cnuas_create_qp,
	.modify_qp = cnuas_modify_qp,
	.destroy_qp = cnuas_destroy_qp,

	.create_cq = cnuas_create_cq,
	.destroy_cq = cnuas_destroy_cq,
	.poll_cq = cnuas_poll_cq,
	.req_notify_cq = cnuas_req_notify_cq,

	.reg_user_mr = cnuas_reg_user_mr,
	/*
	 * Peer memory arrives here.  Registering this op is what makes
	 * ib_core advertise IB_USER_VERBS_CMD_REG_DMABUF_MR /
	 * UVERBS_METHOD_REG_DMABUF_MR, so a userspace consumer with a
	 * new enough rdma-core can call ibv_reg_dmabuf_mr() on a
	 * CnuasGPU export.
	 */
	.reg_user_mr_dmabuf = cnuas_reg_user_mr_dmabuf,
	.dereg_mr = cnuas_dereg_mr,

	.post_send = cnuas_post_send,
	.post_recv = cnuas_post_recv,

	.create_srq = cnuas_create_srq,
	.modify_srq = cnuas_modify_srq,
	.query_srq = cnuas_query_srq,
	.destroy_srq = cnuas_destroy_srq,
	.post_srq_recv = cnuas_post_srq_recv,

	.attach_mcast = cnuas_attach_mcast,
	.detach_mcast = cnuas_detach_mcast,

	INIT_RDMA_OBJ_SIZE(ib_ucontext, cnuas_ucontext, ibucontext),
	INIT_RDMA_OBJ_SIZE(ib_pd, cnuas_pd, ibpd),
	INIT_RDMA_OBJ_SIZE(ib_ah, cnuas_ah, ibah),
	INIT_RDMA_OBJ_SIZE(ib_cq, cnuas_cq, ibcq),
	INIT_RDMA_OBJ_SIZE(ib_qp, cnuas_qp, ibqp),
	INIT_RDMA_OBJ_SIZE(ib_srq, cnuas_srq, ibsrq),
};

static int __init cnuas_ib_init(void)
{
	struct cnuas_dev *dev;
	unsigned int i;
	int ret;

	/* Compile-time layout sanity (cnuasnic-ib I2).  Each wire-format
	 * struct must match the byte size mandated by the IBA spec; a
	 * stray __packed attribute slip or a missed __be32 would shift
	 * everything downstream.  These checks cost nothing at runtime
	 * (BUILD_BUG_ON evaporates after constant-folding) but fail
	 * the module compile if anyone breaks the layout.
	 */
	BUILD_BUG_ON(sizeof(struct cnuas_lrh) != 8);
	BUILD_BUG_ON(sizeof(struct cnuas_grh) != 40);
	BUILD_BUG_ON(sizeof(struct cnuas_bth) != 12);
	BUILD_BUG_ON(sizeof(struct cnuas_reth) != 16);
	BUILD_BUG_ON(sizeof(struct cnuas_aeth) != 4);
	BUILD_BUG_ON(sizeof(struct cnuas_atomic_eth) != 28);
	BUILD_BUG_ON(sizeof(struct cnuas_atomic_ack_eth) != 8);
	BUILD_BUG_ON(sizeof(struct cnuas_deth) != 8);

	/* Runtime LRH pack/unpack round-trip (cnuasnic-ib I2).  Cheap
	 * one-shot check at module load that catches any future
	 * off-by-one in the bit shifts which the size-only
	 * BUILD_BUG_ONs cannot detect.  pr_err + return -EINVAL on
	 * mismatch so a broken build fails loudly instead of
	 * silently corrupting wire frames.
	 */
	{
		struct cnuas_lrh lrh;
		const u8 vl = 0xa, sl = 0x5, lnh = CNUAS_LNH_BTH;
		const u16 dlid = 0xbeef, slid = 0xcafe;
		const u16 pktlen = 0x123;

		cnuas_lrh_init(&lrh, vl, sl, lnh, dlid, slid, pktlen);
		if (cnuas_lrh_get_vl(&lrh)     != vl    ||
		    cnuas_lrh_get_lver(&lrh)   != 0     ||
		    cnuas_lrh_get_sl(&lrh)     != sl    ||
		    cnuas_lrh_get_lnh(&lrh)    != lnh   ||
		    cnuas_lrh_get_dlid(&lrh)   != dlid  ||
		    cnuas_lrh_get_slid(&lrh)   != slid  ||
		    cnuas_lrh_get_pktlen_words(&lrh) != pktlen) {
			pr_err("cnuas_ib: LRH self-test FAILED (build bug)\n");
			return -EINVAL;
		}
	}

	/*
	 * Native-IB skb builder selftest (cnuasnic-ib I3).  Build a
	 * minimal READ_REQ-shape frame (LRH+BTH+RETH+ICRC+VCRC = 42
	 * bytes, no payload) with deterministic field values and
	 * verify every wire byte.  If cnuas_build_ib_skb() ever
	 * drifts from the IBA wire format this will fire at module
	 * load and return -EINVAL.
	 *
	 * We use alloc_netdev_dummy() because netdev_alloc_skb()
	 * needs a real netdev pointer (it pokes ->dev_net_rcu for
	 * NUMA hints) but we don't actually transmit the skb.
	 */
	{
		struct net_device *dummy;
		struct cnuas_qp *stub_qp;
		struct cnuas_dev *stub_dev;
		struct ib_send_wr stub_wr = {};
		struct sk_buff *skb = NULL;
		const u64 reth_addr = 0x0011223344556677ULL;
		const u32 reth_rkey = 0xdeadbeef;
		const u32 reth_length = 0x1000;
		const u32 psn = 0x123456;
		const u8 opcode = CNUAS_OP_RC_RDMA_READ_REQ;
		int ret_st;
		u16 want_pktlen_words;

		dummy = alloc_netdev_dummy(0);
		if (!dummy) {
			pr_err("cnuas_ib: I3 selftest: alloc_netdev_dummy failed\n");
			return -ENOMEM;
		}
		stub_dev = kzalloc(sizeof(*stub_dev), GFP_KERNEL);
		stub_qp = kzalloc(sizeof(*stub_qp), GFP_KERNEL);
		if (!stub_dev || !stub_qp) {
			kfree(stub_dev);
			kfree(stub_qp);
			free_netdev(dummy);
			return -ENOMEM;
		}

		stub_dev->lid = 0x0001;
		stub_qp->dev = stub_dev;
		stub_qp->qp_num = 0x0a;
		stub_qp->dest_qp_num = 0x14;
		stub_qp->dest_lid = 0x0002;
		stub_qp->sl = 3;
		stub_qp->qp_type = IB_QPT_RC;

		ret_st = cnuas_build_ib_skb(stub_qp, dummy, &stub_wr,
					     opcode, psn,
					     /*include_reth=*/true,
					     reth_addr, reth_rkey,
					     reth_length,
					     /*sge_offset=*/0,
					     /*chunk_len=*/0,
					     /*set_ackreq=*/true,
					     &skb);
		if (ret_st || !skb) {
			kfree(stub_dev);
			kfree(stub_qp);
			free_netdev(dummy);
			pr_err("cnuas_ib: I3 selftest: build_ib_skb ret=%d skb=%p\n",
			       ret_st, skb);
			return -EINVAL;
		}

		/* Expected wire length:
		 *   LRH(8) + BTH(12) + RETH(16) + ICRC(4) + VCRC(2) = 42
		 *   pktlen (excluding VCRC) = 40 bytes = 10 words
		 */
		want_pktlen_words = (CNUAS_LRH_LEN + CNUAS_BTH_LEN +
				     CNUAS_RETH_LEN + CNUAS_ICRC_LEN) / 4;
		if (skb->len != 42) {
			pr_err("cnuas_ib: I3 selftest: wrong skb->len %u (want 42)\n",
			       skb->len);
			goto i3_fail;
		}

		{
			const struct cnuas_lrh *l =
				(const struct cnuas_lrh *)skb->data;
			const struct cnuas_bth *b =
				(const struct cnuas_bth *)(skb->data
							 + CNUAS_LRH_LEN);
			const struct cnuas_reth *r =
				(const struct cnuas_reth *)(skb->data
							 + CNUAS_LRH_LEN
							 + CNUAS_BTH_LEN);

			if (cnuas_lrh_get_vl(l)       != 0       ||
			    cnuas_lrh_get_lver(l)     != 0       ||
			    cnuas_lrh_get_sl(l)       != 3       ||
			    cnuas_lrh_get_lnh(l)      != CNUAS_LNH_BTH ||
			    cnuas_lrh_get_dlid(l)     != 0x0002  ||
			    cnuas_lrh_get_slid(l)     != 0x0001  ||
			    cnuas_lrh_get_pktlen_words(l) != want_pktlen_words) {
				pr_err("cnuas_ib: I3 selftest: LRH mismatch\n");
				goto i3_fail;
			}
			if (b->opcode != opcode ||
			    cnuas_bth_get_dqpn(b) != 0x14 ||
			    cnuas_bth_get_psn(b)  != psn  ||
			    cnuas_bth_get_padcnt(b) != 0) {
				pr_err("cnuas_ib: I3 selftest: BTH mismatch\n");
				goto i3_fail;
			}
			if (cnuas_reth_get_va(r)         != reth_addr   ||
			    cnuas_reth_get_rkey(r)       != reth_rkey   ||
			    cnuas_reth_get_dma_length(r) != reth_length) {
				pr_err("cnuas_ib: I3 selftest: RETH mismatch\n");
				goto i3_fail;
			}
		}

		kfree_skb(skb);
		kfree(stub_dev);
		kfree(stub_qp);
		free_netdev(dummy);
		pr_info("cnuas_ib: I3 selftest OK (LRH+BTH+RETH+ICRC+VCRC=%zu bytes)\n",
			CNUAS_LRH_LEN + CNUAS_BTH_LEN +
			CNUAS_RETH_LEN + CNUAS_ICRC_LEN +
			CNUAS_VCRC_LEN);
		goto i3_done;
i3_fail:
		kfree_skb(skb);
		kfree(stub_dev);
		kfree(stub_qp);
		free_netdev(dummy);
		return -EINVAL;
i3_done:
		;
	}

	cnuas_ll_mode = cnuas_parse_ll_mode(ib_link_layer);
	pr_info("cnuas_ib: link layer mode = %s\n",
		cnuas_ll_mode == CNUAS_LL_IB     ? "ib (native InfiniBand)"
	      : cnuas_ll_mode == CNUAS_LL_HYBRID ? "hybrid (port1=eth, port2=ib)"
					           : "eth (RoCEv2 over Ethernet)");

	dev = ib_alloc_device(cnuas_dev, ibdev);
	if (!dev)
		return -ENOMEM;

	dev->lid = 1;
	dev->node_guid = 0x0248434149000001ULL;
	memset(&dev->gid, 0, sizeof(dev->gid));
	dev->gid.global.subnet_prefix = cpu_to_be64(0xfe80000000000000ULL);
	dev->gid.global.interface_id = cpu_to_be64(dev->node_guid);

	spin_lock_init(&dev->qp_lock);
	dev->next_qp_num = CNUAS_QPN_USER_BASE;
	for (i = 0; i < CNUAS_QP_HASH_SIZE; i++)
		INIT_HLIST_HEAD(&dev->qp_hash[i]);
	xa_init_flags(&dev->mr_xa, XA_FLAGS_ALLOC1);
	spin_lock_init(&dev->cq_lock);
	atomic64_set(&dev->icrc_drops, 0);
	spin_lock_init(&dev->mcast_lock);
	INIT_LIST_HEAD(&dev->mcast_list);

	dev->ibdev.node_type = RDMA_NODE_IB_CA;
	/*
	 * Single port for both pure "eth" and pure "ib" modes;
	 * hybrid mode exposes two ports so consumers can pick
	 * link layer per port the way real HCAs do.  Phase I4
	 * will wire the second port through QEMU; until then
	 * hybrid still works because the kernel registers both
	 * ports but the second one has no netdev backing and
	 * stays in PORT_DOWN.
	 */
	dev->ibdev.phys_port_cnt =
		(cnuas_ll_mode == CNUAS_LL_HYBRID) ? 2 : 1;
	dev->ibdev.num_comp_vectors = 1;
	dev->ibdev.node_guid = cpu_to_be64(dev->node_guid);
	dev->ibdev.dev.parent = NULL;
	/* Seed a human-readable node description.  Userspace tools
	 * (smpquery, ibnetdiscover) display this verbatim and our
	 * SMA NodeDescription GET handler (Phase I5b) just copies
	 * it into the response.  Sysfs lets the admin override at
	 * runtime via /sys/class/infiniband/<dev>/node_desc.
	 */
	strscpy(dev->ibdev.node_desc, "Cnuas RoCE-IB-vNIC",
		sizeof(dev->ibdev.node_desc));

	/*
	 * Modern uverbs disables every write-style command whose bit
	 * isn't set in uverbs_cmd_mask; the in-kernel default mask
	 * leaves POST_SEND/POST_RECV/REQ_NOTIFY_CQ off because not
	 * every driver implements them (e.g., transport-less PD-only
	 * drivers).  rxe and siw set them explicitly; do the same so
	 * libibverbs's ioctl path can reach our .post_recv etc.
	 */
	dev->ibdev.uverbs_cmd_mask |=
		BIT_ULL(IB_USER_VERBS_CMD_POST_SEND) |
		BIT_ULL(IB_USER_VERBS_CMD_POST_RECV) |
		BIT_ULL(IB_USER_VERBS_CMD_REQ_NOTIFY_CQ) |
		BIT_ULL(IB_USER_VERBS_CMD_POLL_CQ) |
		BIT_ULL(IB_USER_VERBS_CMD_CREATE_SRQ) |
		BIT_ULL(IB_USER_VERBS_CMD_MODIFY_SRQ) |
		BIT_ULL(IB_USER_VERBS_CMD_QUERY_SRQ) |
		BIT_ULL(IB_USER_VERBS_CMD_DESTROY_SRQ) |
		BIT_ULL(IB_USER_VERBS_CMD_POST_SRQ_RECV) |
		BIT_ULL(IB_USER_VERBS_CMD_ATTACH_MCAST) |
		BIT_ULL(IB_USER_VERBS_CMD_DETACH_MCAST) |
		BIT_ULL(IB_USER_VERBS_CMD_CREATE_AH) |
		BIT_ULL(IB_USER_VERBS_CMD_DESTROY_AH);

	ib_set_device_ops(&dev->ibdev, &cnuas_ib_ops);

	/*
	 * Bind to the cnuas_net netdev BEFORE register so ib_core's
	 * GID-table machinery picks up the netdev's IPv4/IPv6
	 * addresses as RoCE GIDs (and re-runs whenever the addresses
	 * change).  Without this, query_gid would return our static
	 * fe80:: GID for native-IB transport but the GID table for
	 * RoCE stays empty and modify_qp(RTR) at the peer fails
	 * with "Failed to modify QP to RTR".
	 */
	dev->adapter = cnuas_net_get_primary_adapter();
	if (dev->adapter)
		dev->netdev = dev->adapter->netdev;
	if (dev->netdev) {
		ret = ib_device_set_netdev(&dev->ibdev, dev->netdev, 1);
		if (ret) {
			pr_err("cnuas_ib: ib_device_set_netdev failed: %d\n",
			       ret);
			xa_destroy(&dev->mr_xa);
			ib_dealloc_device(&dev->ibdev);
			return ret;
		}

		/* Native-IB LID derivation (Phase I7 of cnuasnic-ib).
		 *
		 * Every CA needs a unique LID inside the IB subnet.
		 * Real fabrics get LIDs assigned by an SM during
		 * subnet discovery; for I7 we run without an SM, so
		 * we synthesise the LID deterministically from the
		 * last byte of the netdev MAC.  Our QEMU launch
		 * scheme assigns MACs 52:54:00:42:00:NN so vm-aN
		 * lands at LID N.  When the in-switch SM ships in
		 * Phase I5e it will overwrite this with whatever the
		 * SM-assigned LID is.
		 *
		 * 0 is the IBA "invalid LID" sentinel so we clamp
		 * the low byte into [1..0xfe] (0xff being permissive-
		 * LID which we never want as a unicast destination).
		 */
		{
			u8 last = dev->netdev->dev_addr[ETH_ALEN - 1];

			if (last == 0)
				last = 1;
			else if (last == 0xff)
				last = 0xfe;
			dev->lid = last;
			pr_info("cnuas_ib: derived LID %u from MAC %pM\n",
				dev->lid, dev->netdev->dev_addr);
		}
	}

	/*
	 * MR teardown runs on a private queue rather than a system one
	 * so module exit can flush it: the work item calls back into
	 * this module, and a pending item at unload would be a call
	 * into freed text.  Created last, because nothing can register
	 * an MR until ib_register_device() succeeds.
	 */
	cnuas_mr_wq = alloc_workqueue("cnuas_ib_mr", WQ_UNBOUND, 0);
	if (!cnuas_mr_wq) {
		xa_destroy(&dev->mr_xa);
		ib_dealloc_device(&dev->ibdev);
		return -ENOMEM;
	}

	ret = ib_register_device(&dev->ibdev, CNUAS_IB_DRV_NAME, NULL);
	if (ret) {
		destroy_workqueue(cnuas_mr_wq);
		cnuas_mr_wq = NULL;
		xa_destroy(&dev->mr_xa);
		ib_dealloc_device(&dev->ibdev);
		return ret;
	}

	WRITE_ONCE(cnuas_dev_instance, dev);

	ret = cnuas_net_rx_register(&cnuas_rocev2_rx_nb);
	if (ret) {
		WRITE_ONCE(cnuas_dev_instance, NULL);
		ib_unregister_device(&dev->ibdev);
		xa_destroy(&dev->mr_xa);
		ib_dealloc_device(&dev->ibdev);
		return ret;
	}

	pr_info("cnuas_ib: registered IB device (netdev=%s)\n",
		dev->netdev ? dev->netdev->name : "<deferred>");

	return 0;
}

static void __exit cnuas_ib_exit(void)
{
	struct cnuas_dev *dev = cnuas_dev_instance;

	cnuas_net_rx_unregister(&cnuas_rocev2_rx_nb);

	if (dev) {
		WRITE_ONCE(cnuas_dev_instance, NULL);
		/* Wait for any RX notifier walks still inside an
		 * rcu_read_lock to drain before we tear the IB device
		 * down.
		 */
		synchronize_rcu();
		ib_unregister_device(&dev->ibdev);
		/*
		 * ib_unregister_device has dereg'd every MR, but the
		 * final put may only have queued the teardown, and the
		 * struct itself is freed by RCU.  Drain both before the
		 * module text goes away.
		 */
		if (cnuas_mr_wq) {
			destroy_workqueue(cnuas_mr_wq);
			cnuas_mr_wq = NULL;
		}
		rcu_barrier();
		xa_destroy(&dev->mr_xa);
		ib_dealloc_device(&dev->ibdev);
	}

	pr_info("cnuas_ib: unregistered\n");
}

module_init(cnuas_ib_init);
module_exit(cnuas_ib_exit);
