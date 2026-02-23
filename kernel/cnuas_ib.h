#ifndef CNUAS_IB_H
#define CNUAS_IB_H

#include <rdma/ib_verbs.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_pack.h>
#include <linux/dma-buf.h>
#include <linux/if_ether.h>
#include <linux/iosys-map.h>
#include <linux/list.h>
#include <linux/hash.h>
#include <linux/kref.h>
#include <linux/rcupdate.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <linux/timer.h>
#include <linux/atomic.h>

#include "cnuas_net.h"

#define CNUAS_IB_DRV_NAME    "cnuas_ib"
#define CNUAS_IB_DRV_VERSION "0.2.0"
#define CNUAS_ABI_VERSION    1

#define CNUAS_MAX_QP         256

/*
 * QPN allocation policy.
 *
 * IBA reserves QPN 0 for SMI (subnet management) and QPN 1 for GSI
 * (general management).  Every other QP gets a value >=
 * CNUAS_QPN_USER_BASE from a running counter so the well-known
 * MAD QPNs are never colonized by a UD/RC consumer.
 *
 * We pick 2 as the user base so we leave only the two reserved
 * slots out of the counter range (anything higher just wastes a
 * few QPN bits per device).
 */
#define CNUAS_QPN_SMI        0u
#define CNUAS_QPN_GSI        1u
#define CNUAS_QPN_USER_BASE  2u
#define CNUAS_MAX_CQ         256
#define CNUAS_MAX_MR         256
#define CNUAS_MAX_PD         64
#define CNUAS_MAX_QP_WR      4096
#define CNUAS_MAX_CQE        4096
#define CNUAS_MAX_SGE        16
#define CNUAS_MAX_INLINE     256
#define CNUAS_GID_TBL_LEN    1024

/*
 * QP lookup table for the RoCEv2 RX path.
 *
 * Number of buckets is a power of two so qp_num & (N-1) is the
 * hash; sized to CNUAS_MAX_QP so load factor is at most 1.0 and
 * collisions are rare in practice.  Readers in the RX notifier
 * walk the bucket under rcu_read_lock(); writers (create/destroy
 * QP) hold dev->qp_lock and use hlist_add_head_rcu /
 * hlist_del_rcu.
 */
#define CNUAS_QP_HASH_BITS   8
#define CNUAS_QP_HASH_SIZE   (1u << CNUAS_QP_HASH_BITS)
#define CNUAS_QP_HASH_MASK   (CNUAS_QP_HASH_SIZE - 1)

struct cnuas_dev {
	struct ib_device ibdev;
	struct cnuas_adapter *adapter;
	struct net_device *netdev;

	u16 lid;
	union ib_gid gid;
	u64 node_guid;

	/* qp_lock guards next_qp_num + writes to qp_hash[].  Readers
	 * (the RX notifier) walk qp_hash[] under rcu_read_lock() only.
	 */
	spinlock_t qp_lock;
	u32 next_qp_num;
	struct hlist_head qp_hash[CNUAS_QP_HASH_SIZE];

	/* MR lookup by lkey.  The reg_user_mr op allocates a 32-bit
	 * index from this xarray and stores it in mr->lkey, so the
	 * RX path can resolve sge->lkey -> struct cnuas_mr * in
	 * O(log n) without ever casting a kernel pointer through a
	 * u32.
	 */
	struct xarray mr_xa;

	spinlock_t cq_lock;

	/* ICRC validation counters (cnuasnic-icrc).  Bumped per-frame
	 * by cnuas_validate_icrc when a non-zero ICRC fails to
	 * match the computed value.  Visible to userspace via the
	 * debugfs cnuas_ib/<ibdev>/icrc_drops file (if/when we add
	 * a debugfs node); for now they're inspectable via
	 * `cat /sys/kernel/debug/...` or kgdb.
	 */
	atomic64_t icrc_drops;

	/* Multicast attach table (cnuasnic-ud-mcast).  Each entry binds
	 * one UD QP to one IB multicast GID (mgid).  RX path walks
	 * this list when it sees a frame addressed to the well-known
	 * UD-mcast QPN (0xffffff) with a multicast destination MAC,
	 * fans out a delivery to every QP whose mgid resolves to
	 * that MAC.  Walks under rcu_read_lock; mutations hold
	 * mcast_lock.
	 */
	spinlock_t mcast_lock;
	struct list_head mcast_list;
};

/*
 * One (QP, multicast-GID) binding.  Created by attach_mcast,
 * destroyed by detach_mcast (or by destroy_qp, which sweeps any
 * leftover bindings to avoid a stale-QP UAF in the RX fan-out).
 */
struct cnuas_mcast {
	struct list_head node;	/* dev->mcast_list */
	struct rcu_head rcu;
	u32 qp_num;
	union ib_gid mgid;
	u8 dmac[ETH_ALEN];	/* resolved from mgid for fast RX match */
};

struct cnuas_mr;

struct cnuas_ucontext {
	struct ib_ucontext ibucontext;
};

struct cnuas_pd {
	struct ib_pd ibpd;
};

/*
 * Address handle.  Captures the resolved L2 (MAC/LID) and, for
 * RoCEv2, L3 (IPv4 mapped out of dgid.global.interface_id) state
 * needed to push a frame onto the wire from .post_send.
 */
struct cnuas_ah {
	struct ib_ah ibah;
	enum rdma_ah_attr_type ah_type;
	u8 dmac[ETH_ALEN];
	__be32 dest_ip;		/* RoCEv2 only; 0 for IB-LRH */
	u16 dlid;		/* IB only;     0 for RoCEv2 */
	u8 sl;
	u8 hop_limit;
	u8 sgid_index;
	u8 traffic_class;
};

struct cnuas_cqe {
	u32 qp_num;
	u32 wr_id_lo;
	u32 wr_id_hi;
	u32 byte_len;
	u32 status;
	u32 opcode;
	u32 wc_flags;	/* IB_WC_* flags (eg IB_WC_GRH on UD recv)   */
	u32 src_qp;	/* UD recv: peer's QPN from DETH; else 0      */
};

struct cnuas_cq {
	struct ib_cq ibcq;
	spinlock_t lock;
	struct cnuas_cqe *entries;
	u32 num_entries;
	u32 head;
	u32 tail;
	u32 overruns;          /* # CQEs dropped due to ring full */
};

enum cnuas_qp_state {
	CNUAS_QP_STATE_RESET,
	CNUAS_QP_STATE_INIT,
	CNUAS_QP_STATE_RTR,
	CNUAS_QP_STATE_RTS,
	CNUAS_QP_STATE_ERROR,
};

/*
 * Receive Work Queue Entry.  Pins one user buffer (described by
 * a sub-range of an MR) plus the wr_id reported back in the
 * completion.  Phase H2 supports exactly one SGE per WQE; the
 * vast majority of consumers (rxe, libibverbs samples, perftest)
 * fit in that envelope.  Phase H3 will widen this if needed.
 *
 * The slot owns a reference on the MR for as long as it is armed,
 * so a consumer that deregisters while receives are outstanding
 * cannot pull the backing out from under the RX path.  Ownership
 * of that reference transfers to the caller on
 * cnuas_qp_recv_commit(); cnuas_qp_recv_bail() leaves it here.
 */
struct cnuas_recv_wqe {
	u64 wr_id;
	struct cnuas_mr *mr;	/* reference held while used != 0 */
	u64 mr_offset;		/* offset into the MR in bytes    */
	u32 length;
	u8  used;
};

/*
 * One outstanding (unacked) send Work Request.  Allocated per WR by
 * post_send, freed when the responder ACKs it (or when the QP
 * transitions to ERROR after the retry budget is exhausted).
 *
 * The cloned skb is retained so the retransmit timer can re-emit
 * the same wire bytes verbatim without having to walk the umem
 * scatterlist again -- avoids racing against application memory
 * being freed/remapped between the original send and the retry.
 */
struct cnuas_unacked_wr {
	struct list_head list;	/* qp->unacked_list */
	u32 psn;		/* 24-bit PSN this packet carries  */
	u64 wr_id;		/* completion wr_id                 */
	u32 byte_len;
	enum ib_wc_opcode wc_opcode;
	bool signaled;		/* WR carried IB_SEND_SIGNALED, or
				 * sq_sig_all was set on the QP --
				 * absorb_ack only emits CQEs for
				 * signaled WRs.
				 */
	struct sk_buff *tx_skb_template;	/* cloned each retransmit */
};

#define CNUAS_DEFAULT_SEND_WINDOW	16
#define CNUAS_DEFAULT_RETRY_CNT	7
#define CNUAS_DEFAULT_RNR_RETRY	7
/* attr->timeout = 14 (IBA default) -> 4.096us * 2^14 = ~67 ms. */
#define CNUAS_DEFAULT_RETRY_TIMER_MS	100
/* Max outstanding RDMA READs / atomics per QP.  IBA allows up to
 * 256 in the extended spec; rxe uses 32 by default but caps higher.
 * We size for 1024 so perftest's ib_atomic_bw (which posts a deep
 * burst back-to-back under sq_lock before yielding to NAPI, so any
 * slot wrap before the in-flight atomic_acks land surfaces as
 * EBUSY -> "Couldn't post send") has plenty of headroom.  Cost is
 * just memory: 64 bytes/slot * 1024 = 64 KiB per QP.
 */
#define CNUAS_READ_INFLIGHT_SLOTS	1024

/*
 * Requester-side bookkeeping for one outstanding RDMA READ or
 * atomic op.  Indexed in qp->read_inflight by (psn & mask) at
 * post_send time; looked up by the same mask when the response
 * (READ_RESP_* or ATOMIC_ACK) arrives.
 *
 * The struct is shared between READ and atomic because both
 * carry the same requester-side state (where to land the
 * returned data, what wr_id + wc_opcode to report) and they
 * collide neither in PSN nor in slot index -- the table is
 * sized larger than any reasonable in-flight count for either.
 */
enum cnuas_inflight_kind {
	CNUAS_INFLIGHT_NONE = 0,
	CNUAS_INFLIGHT_READ,
	CNUAS_INFLIGHT_ATOMIC_CMP_SWP,
	CNUAS_INFLIGHT_ATOMIC_FETCH_ADD,
};

struct cnuas_read_inflight {
	bool valid;
	u8 kind;			/* enum cnuas_inflight_kind */
	u32 psn;		/* PSN of the request we sent */
	u64 wr_id;		/* wr_id to report in the completion */
	struct cnuas_mr *mr;	/* landing buffer; reference held
				 * while valid */
	u64 mr_offset;
	u32 length;		/* total bytes expected */
	u32 received;		/* bytes copied so far across RESP_* */
};

struct cnuas_qp {
	struct ib_qp ibqp;
	struct cnuas_dev *dev;
	struct cnuas_cq *send_cq;
	struct cnuas_cq *recv_cq;

	spinlock_t sq_lock;
	spinlock_t rq_lock;

	u32 qp_num;
	enum cnuas_qp_state state;

	/* Destination identity, latched at modify_qp(RTR). */
	bool is_roce;		/* false = native IB-LRH framing  */
	u16 dest_lid;
	u32 dest_qp_num;
	u8  dest_mac[ETH_ALEN];
	__be32 dest_ip;
	u8  sgid_index;
	u8  traffic_class;
	u8  hop_limit;
	u8  sl;

	/* Next outgoing PSN (24-bit, wraps).  Init from
	 * attr->sq_psn at modify_qp(RTS).
	 */
	u32 next_psn;

	/* Expected next inbound PSN.  Seeded from attr->rq_psn at
	 * RTR; advanced by the RX path on every accepted frame.
	 */
	u32 expected_psn;

	/* Receive ring.  Allocated at create_qp from
	 * attr->cap.max_recv_wr (rounded up to power of two), filled
	 * by post_recv, drained by the RX notifier.
	 */
	struct cnuas_recv_wqe *recv_ring;
	u32 recv_ring_size;	/* power of two, 0 if not allocated */
	u32 recv_head;		/* RX consumer  */
	u32 recv_tail;		/* post_recv producer  */

	/*
	 * RC reliability bookkeeping (Phase H3).
	 *
	 *   unacked_list      -- FIFO of struct cnuas_unacked_wr,
	 *                        oldest first.  Drained by the ACK
	 *                        absorption path; walked by the
	 *                        retransmit timer.
	 *   unacked_count     -- length of unacked_list; throttled
	 *                        against max_send_window.
	 *   max_send_window   -- max in-flight WRs (sliding window).
	 *                        Derived from attr->cap.max_send_wr
	 *                        and attr->max_rd_atomic at RTS.
	 *   last_acked_psn    -- cumulative-ACK point (24-bit).
	 *   retry_timer       -- per-QP RTO timer; armed when
	 *                        unacked_list is non-empty.
	 *   retry_timer_jiffies -- RTO interval; derived from
	 *                        attr->timeout at RTS.
	 *   retry_cnt_remaining     -- attr->retry_cnt budget.
	 *   rnr_retry_cnt_remaining -- attr->rnr_retry budget.
	 *   min_rnr_timer_jiffies   -- min_rnr_timer (encoded into
	 *                        the AETH we send back on RNR).
	 *   read_in_flight     -- requester-side: outstanding RDMA
	 *                        READ requests keyed by PSN.  Each
	 *                        entry pins the local landing-buffer
	 *                        MR + offset + wr_id so the matching
	 *                        READ_RESP_* stream can copy in and
	 *                        generate the right completion.
	 */
	spinlock_t unacked_lock;
	struct list_head unacked_list;
	u32 unacked_count;
	u32 max_send_window;
	u32 in_flight_wrs;       /* count of WRs awaiting completion,
				  * regardless of fragment count.  This
				  * is what the consumer's tx_depth /
				  * max_send_wr really throttles. */
	u32 last_acked_psn;
	struct timer_list retry_timer;
	unsigned long retry_timer_jiffies;
	u8 retry_cnt_remaining;
	u8 rnr_retry_cnt_remaining;
	u8 min_rnr_timer;	/* IBA-encoded; 0..31 -> 655us..491ms */
	bool sq_sig_all;	/* QP-wide signaled-all from create_qp */

	/* Path MTU in bytes.  Latched from attr->path_mtu at
	 * modify_qp(RTR); defaults to 4096 at create_qp.  Caps the
	 * per-fragment BTH payload on TX so that any single wire frame
	 * (header + payload + trailing ICRC) fits within the underlying
	 * netdev's MTU AND within the IB spec's MTU ladder
	 * (256/512/1024/2048/4096).  WR payloads larger than this get
	 * fragmented into FIRST + N*MIDDLE + LAST sequences.
	 */
	u32 path_mtu_bytes;

	/* Responder-side state for in-progress multi-packet message.
	 * IBA RC guarantees in-order delivery so we never assemble
	 * more than one message at a time per QP.  Updated on
	 * SEND_FIRST / WRITE_FIRST, accumulates across MIDDLEs,
	 * cleared on LAST.  On hard error (NAK / OOSEQ) we clear
	 * eagerly so a retransmit can re-establish.
	 */
	struct {
		bool active;
		bool is_send;          /* false = write */
		bool wants_imm;        /* LAST_IMM expected -> RECV_RDMA_WITH_IMM */
		/* SEND only: */
		u64 wr_id;
		/* WRITE only: */
		u32 rkey;
		/* Common (resolved at FIRST, valid through LAST).  The
		 * reference is held for the whole assembly window and
		 * dropped when the message completes or aborts. */
		struct cnuas_mr *mr;
		u64 base_mr_offset;    /* where the message lands in the MR */
		u32 expected_total;    /* total bytes (RETH for WRITE,
				        * recv WQE length for SEND) */
		u32 received;          /* bytes copied so far */
	} rx_msg;

	/* Requester-side outstanding RDMA READs.  Power-of-two sized;
	 * indexed by (psn & mask).  IBA RC allows max_rd_atomic
	 * outstanding READs, default 1 -- we keep 16 slots so the
	 * stack can pipeline modest READ ladders.
	 */
	struct cnuas_read_inflight *read_inflight;
	u32 read_inflight_mask;
	spinlock_t read_inflight_lock;

	/* RCU-protected hash table linkage; readers in the RX
	 * notifier walk the bucket without taking any per-QP lock.
	 */
	struct hlist_node hash_node;

	enum ib_qp_type qp_type;

	/* UD Q_Key (cnuasnic-ud-mcast).  Latched at modify_qp(RTR) from
	 * attr->qkey; carried in DETH on every UD frame and matched
	 * against the receiver's qp->qkey on RX (mismatch -> silent
	 * drop, per IBA C9-50).  Only meaningful for IB_QPT_UD; RC
	 * leaves this 0.
	 */
	u32 qkey;

	/* If non-NULL, this QP draws inbound SEND buffers from a
	 * shared receive queue instead of its own recv_ring.  IBA
	 * QP attr->srq is captured here at create_qp; once set, the
	 * per-QP recv_ring is unused (NULL).
	 */
	struct cnuas_srq *srq;
};

/*
 * Memory region.
 *
 * Two backings, one interface.
 *
 *   CNUAS_MR_UMEM    an ordinary ib_umem over pinned host pages.
 *                    Data movement is sg_pcopy_{to,from}_buffer over
 *                    the umem scatterlist.
 *
 *   CNUAS_MR_DMABUF  a dma-buf imported from a peer exporter --
 *                    in practice CnuasGPU's BAR1 peer-memory export.
 *                    The bytes are device MMIO, so the mapping is an
 *                    iosys_map tagged is_iomem and data movement is
 *                    iosys_map_memcpy_{to,from} (memcpy_toio/fromio).
 *
 * Nothing outside cnuas_mr_read() / cnuas_mr_write() /
 * cnuas_mr_atomic() may look at either field: that is the whole
 * point of the split. A peer MR must never be handed to code that
 * assumes mr->umem is non-NULL, and BAR MMIO must never be treated
 * as ordinary pinned RAM.
 *
 * Lifetime: refcounted, because posted receive WQEs and in-flight
 * RDMA READ / atomic slots hold on to an MR long after the verb that
 * referenced it returned. ib_dereg_mr() only drops the consumer's
 * reference and unpublishes the key; the backing goes away when the
 * last WQE that named it has drained. Teardown (ib_umem_release,
 * dma_buf_vunmap, dma_buf_put) sleeps and the last put can happen in
 * the RX softirq, so it is bounced through a work item, and the
 * struct itself is freed by RCU so lookups can safely race an erase.
 */
enum cnuas_mr_kind {
	CNUAS_MR_UMEM = 0,
	CNUAS_MR_DMABUF,
};

struct cnuas_mr {
	struct ib_mr ibmr;
	struct kref ref;
	struct rcu_head rcu;
	struct work_struct release_work;
	struct cnuas_dev *dev;

	enum cnuas_mr_kind kind;

	/* CNUAS_MR_UMEM */
	struct ib_umem *umem;

	/* CNUAS_MR_DMABUF */
	struct dma_buf *dmabuf;
	struct iosys_map map;		/* vmapped for the MR's lifetime */
	u64 dmabuf_offset;		/* MR byte 0 within the dma-buf   */
	bool vmapped;
	bool cpu_access;		/* dma_buf_begin_cpu_access held  */
	enum dma_data_direction cpu_dir;	/* direction it was taken in */
	/* The exporter refused CPU access in a writing direction, so
	 * the window is read-only.  dma-buf has no read-only vmap;
	 * honouring that refusal is the importer's job and this flag
	 * is how the data path does it.
	 */
	bool read_only;

	u64 iova;
	u64 length;
	u32 lkey;
	u32 rkey;

	/* IB_ACCESS_* as registered.  The host MR path used to drop
	 * these on the floor; every remote and local operation now
	 * checks them, so a REMOTE_READ-only region cannot be written
	 * by a peer and a region without LOCAL_WRITE cannot land a
	 * receive.
	 */
	int access_flags;
};/*
 * Shared Receive Queue.  IBA semantics: a single recv ring that
 * multiple QPs (within the same PD) draw incoming SEND payloads
 * from.  Without SRQ each QP has its own dedicated recv_ring, so
 * a server pattern with N clients posts N*depth buffers; SRQ lets
 * it post one pool and any QP that needs a buffer consumes from
 * that pool, which is the standard scaling pattern for libfabric
 * verbs and MPI's RC fan-out.
 *
 * Implementation choice: same ring shape as struct cnuas_qp's
 * recv_ring (power-of-two depth, head/tail indices, struct
 * cnuas_recv_wqe per slot), just shared.  Locking is per-SRQ so
 * multiple QPs can post + drain concurrently.
 *
 * Phase H5d: only the basic shape -- no event-driven SRQ limit
 * watermark (modify_srq with attr->srq_limit is accepted but the
 * SRQ_LIMIT_REACHED async event is not surfaced).  Real-world
 * consumers we've seen (perftest's ibv_srq_pingpong) don't use
 * the limit notification.
 */
struct cnuas_srq {
	struct ib_srq ibsrq;
	spinlock_t lock;
	struct cnuas_recv_wqe *ring;
	u32 ring_size;          /* power of two */
	u32 head;               /* RX consumer (any bound QP) */
	u32 tail;               /* post_srq_recv producer */
	u32 srq_limit;          /* IBA modify_srq limit (informational only) */
};

static inline struct cnuas_dev *to_cnuas_dev(struct ib_device *ibdev)
{
	return container_of(ibdev, struct cnuas_dev, ibdev);
}

static inline struct cnuas_pd *to_cnuas_pd(struct ib_pd *ibpd)
{
	return container_of(ibpd, struct cnuas_pd, ibpd);
}

static inline struct cnuas_cq *to_cnuas_cq(struct ib_cq *ibcq)
{
	return container_of(ibcq, struct cnuas_cq, ibcq);
}

static inline struct cnuas_qp *to_cnuas_qp(struct ib_qp *ibqp)
{
	return container_of(ibqp, struct cnuas_qp, ibqp);
}

static inline struct cnuas_mr *to_cnuas_mr(struct ib_mr *ibmr)
{
	return container_of(ibmr, struct cnuas_mr, ibmr);
}

static inline struct cnuas_ucontext *to_cnuas_ucontext(struct ib_ucontext *ibctx)
{
	return container_of(ibctx, struct cnuas_ucontext, ibucontext);
}

static inline struct cnuas_ah *to_cnuas_ah(struct ib_ah *ibah)
{
	return container_of(ibah, struct cnuas_ah, ibah);
}

static inline struct cnuas_srq *to_cnuas_srq(struct ib_srq *ibsrq)
{
	return container_of(ibsrq, struct cnuas_srq, ibsrq);
}

#endif
