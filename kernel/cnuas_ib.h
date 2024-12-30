#ifndef CNUAS_IB_H
#define CNUAS_IB_H

#include <rdma/ib_verbs.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_pack.h>
#include <linux/if_ether.h>

#include "cnuas_net.h"

#define CNUAS_IB_DRV_NAME    "cnuas_ib"
#define CNUAS_IB_DRV_VERSION "0.1.0"
#define CNUAS_ABI_VERSION    1

#define CNUAS_MAX_QP         256
#define CNUAS_MAX_CQ         256
#define CNUAS_MAX_MR         256
#define CNUAS_MAX_PD         64
#define CNUAS_MAX_QP_WR      4096
#define CNUAS_MAX_CQE        4096
#define CNUAS_MAX_SGE        16
#define CNUAS_MAX_INLINE     256

struct cnuas_dev {
	struct ib_device ibdev;
	struct cnuas_adapter *adapter;
	struct net_device *netdev;

	u16 lid;
	union ib_gid gid;
	u64 node_guid;

	spinlock_t qp_lock;
	u32 next_qp_num;

	spinlock_t cq_lock;
};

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
	u32 flags;
	u32 reserved;
};

struct cnuas_cq {
	struct ib_cq ibcq;
	spinlock_t lock;
	struct cnuas_cqe *entries;
	u32 num_entries;
	u32 head;
	u32 tail;
};

enum cnuas_qp_state {
	CNUAS_QP_STATE_RESET,
	CNUAS_QP_STATE_INIT,
	CNUAS_QP_STATE_RTR,
	CNUAS_QP_STATE_RTS,
	CNUAS_QP_STATE_ERROR,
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

	enum ib_qp_type qp_type;
};

struct cnuas_mr {
	struct ib_mr ibmr;
	struct ib_umem *umem;
	u64 iova;
	u64 length;
	u32 lkey;
	u32 rkey;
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

#endif
