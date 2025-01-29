/* SPDX-License-Identifier: Dual MIT/GPL */
/*
 * IBA wire-format definitions used by the Cnuas RDMA driver
 * (cnuas_ib.ko).  Covers Base Transport Header (BTH), Reliable
 * Extended Transport Header (RETH), Immediate Data (ImmDt) and
 * a subset of IBA opcodes that Cnuas actually emits.
 *
 * Layouts follow IBA Volume 1, Release 1.5.1, §9 and the RoCEv2
 * Annex (IBTA RoCEv2 Specification, 1.3).
 */
#ifndef CNUAS_PROTO_H
#define CNUAS_PROTO_H

#include <linux/types.h>
#include <linux/byteorder/generic.h>

#define CNUAS_ROCE_UDP_DPORT		4791
#define CNUAS_ICRC_LEN			4
#define CNUAS_DEFAULT_PKEY		0xFFFF
#define CNUAS_BTH_TVER			0

/* IBA Base Transport Header — 12 bytes on the wire. */
struct cnuas_bth {
	__u8	opcode;
	__u8	flags;		/* SE(1) | M(1) | PadCnt(2) | TVer(4)        */
	__be16	pkey;
	__be32	qpn;		/* FECN(1) | BECN(1) | Resv6(6) | dest QPN(24) */
	__be32	apsn;		/* AckReq(1) | Resv7(7) | PSN(24)             */
} __packed;

#define CNUAS_BTH_LEN	sizeof(struct cnuas_bth)

/* IBA RDMA Extended Transport Header — 16 bytes, follows BTH for
 * RDMA WRITE/READ opcodes.
 */
struct cnuas_reth {
	__be64	va;
	__be32	rkey;
	__be32	dma_length;
} __packed;

#define CNUAS_RETH_LEN	sizeof(struct cnuas_reth)
#define CNUAS_IMM_LEN	4

/* Opcode subset.  Numbers are the wire encoding (IBA §9.2.2.4). */
enum {
	CNUAS_OP_RC_SEND_FIRST		= 0x00,
	CNUAS_OP_RC_SEND_MIDDLE	= 0x01,
	CNUAS_OP_RC_SEND_LAST		= 0x02,
	CNUAS_OP_RC_SEND_LAST_IMM	= 0x03,
	CNUAS_OP_RC_SEND_ONLY		= 0x04,
	CNUAS_OP_RC_SEND_ONLY_IMM	= 0x05,
	CNUAS_OP_RC_RDMA_WRITE_FIRST	= 0x06,
	CNUAS_OP_RC_RDMA_WRITE_MIDDLE	= 0x07,
	CNUAS_OP_RC_RDMA_WRITE_LAST	= 0x08,
	CNUAS_OP_RC_RDMA_WRITE_LAST_IMM = 0x09,
	CNUAS_OP_RC_RDMA_WRITE_ONLY	= 0x0a,
	CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM = 0x0b,
	CNUAS_OP_RC_RDMA_READ_REQ	= 0x0c,
	CNUAS_OP_RC_RDMA_READ_RESP_FIRST  = 0x0d,
	CNUAS_OP_RC_RDMA_READ_RESP_MIDDLE = 0x0e,
	CNUAS_OP_RC_RDMA_READ_RESP_LAST   = 0x0f,
	CNUAS_OP_RC_RDMA_READ_RESP_ONLY   = 0x10,
	CNUAS_OP_RC_ACK		= 0x11,
	CNUAS_OP_UD_SEND_ONLY		= 0x64,
	CNUAS_OP_UD_SEND_ONLY_IMM	= 0x65,
};

/* Field-accessor helpers.  Inline so the BTH header lives in the
 * skb data area and we can poke fields without an extra copy.
 */
static inline void cnuas_bth_init(struct cnuas_bth *b)
{
	b->opcode = 0;
	b->flags = CNUAS_BTH_TVER;	/* SE=0 M=0 PadCnt=0 TVer=0     */
	b->pkey = cpu_to_be16(CNUAS_DEFAULT_PKEY);
	b->qpn = 0;
	b->apsn = 0;
}

static inline void cnuas_bth_set_padcnt(struct cnuas_bth *b, u8 pad)
{
	b->flags = (b->flags & 0xcf) | ((pad & 0x3) << 4);
}

static inline u8 cnuas_bth_get_padcnt(const struct cnuas_bth *b)
{
	return (b->flags >> 4) & 0x3;
}

static inline void cnuas_bth_set_dqpn(struct cnuas_bth *b, u32 qpn)
{
	u32 cur = be32_to_cpu(b->qpn);

	b->qpn = cpu_to_be32((cur & 0xff000000) | (qpn & 0x00ffffff));
}

static inline u32 cnuas_bth_get_dqpn(const struct cnuas_bth *b)
{
	return be32_to_cpu(b->qpn) & 0x00ffffff;
}

static inline void cnuas_bth_set_psn(struct cnuas_bth *b, u32 psn)
{
	u32 cur = be32_to_cpu(b->apsn);

	b->apsn = cpu_to_be32((cur & 0xff000000) | (psn & 0x00ffffff));
}

static inline u32 cnuas_bth_get_psn(const struct cnuas_bth *b)
{
	return be32_to_cpu(b->apsn) & 0x00ffffff;
}

static inline void cnuas_bth_set_ackreq(struct cnuas_bth *b, bool ack)
{
	u32 cur = be32_to_cpu(b->apsn);

	if (ack)
		cur |= 0x80000000u;
	else
		cur &= ~0x80000000u;
	b->apsn = cpu_to_be32(cur);
}

/*
 * IBA ACK Extended Transport Header — 4 bytes, follows BTH for
 * RC ACK and READ_RESP frames.
 *
 *   syndrome (1 byte): ACK type or NAK reason — see CNUAS_AETH_SYN_*
 *   msn      (3 bytes): Message Sequence Number from the responder
 *
 * For Cnuas's simple coalesced-ACK model MSN is the highest
 * fully-received contiguous PSN; the sender uses BTH.psn (carried
 * in the same ACK frame) as the cumulative ACK point.
 */
struct cnuas_aeth {
	__be32	syn_msn;	/* syndrome(8) | MSN(24) */
} __packed;

#define CNUAS_AETH_LEN		sizeof(struct cnuas_aeth)

/*
 * AETH syndrome (1-byte) is broken into:
 *   bits [7:5] : code     — 000 ACK, 001 RNR, 011 NAK
 *   bits [4:0] : value    — credits for ACK, timer for RNR, reason for NAK
 *
 * We only generate / parse a handful of values, named here.  See
 * IBA C9-110 for the full table.
 */
#define CNUAS_AETH_CODE_ACK		(0x0u << 5)
#define CNUAS_AETH_CODE_RNR		(0x1u << 5)
#define CNUAS_AETH_CODE_NAK		(0x3u << 5)
#define CNUAS_AETH_CODE_MASK		0xe0u

#define CNUAS_AETH_ACK_CREDITS_MAX	0x1fu	/* in the value field */
#define CNUAS_AETH_RNR_TIMER_DEFAULT	0x12u	/* ~10 ms per IBA C9-110 */

/* NAK reasons (in the low 5 bits when code = NAK). */
#define CNUAS_AETH_NAK_PSN_SEQ_ERR	0x00u
#define CNUAS_AETH_NAK_INVAL_REQ	0x01u
#define CNUAS_AETH_NAK_REM_ACC_ERR	0x02u
#define CNUAS_AETH_NAK_REM_OP_ERR	0x03u
#define CNUAS_AETH_NAK_INVAL_RD_REQ	0x04u

static inline void cnuas_aeth_init(struct cnuas_aeth *a)
{
	a->syn_msn = 0;
}

static inline u8 cnuas_aeth_get_syndrome(const struct cnuas_aeth *a)
{
	return (u8)(be32_to_cpu(a->syn_msn) >> 24);
}

static inline void cnuas_aeth_set_syndrome(struct cnuas_aeth *a, u8 syn)
{
	u32 cur = be32_to_cpu(a->syn_msn);

	a->syn_msn = cpu_to_be32((cur & 0x00ffffff) | ((u32)syn << 24));
}

static inline u32 cnuas_aeth_get_msn(const struct cnuas_aeth *a)
{
	return be32_to_cpu(a->syn_msn) & 0x00ffffff;
}

static inline void cnuas_aeth_set_msn(struct cnuas_aeth *a, u32 msn)
{
	u32 cur = be32_to_cpu(a->syn_msn);

	a->syn_msn = cpu_to_be32((cur & 0xff000000) | (msn & 0x00ffffff));
}

/* Pre-baked ACK / NAK / RNR syndrome bytes for the common cases. */
#define CNUAS_AETH_ACK_OK \
	(CNUAS_AETH_CODE_ACK | CNUAS_AETH_ACK_CREDITS_MAX)
#define CNUAS_AETH_RNR \
	(CNUAS_AETH_CODE_RNR | CNUAS_AETH_RNR_TIMER_DEFAULT)
#define CNUAS_AETH_NAK_OUT_OF_SEQ \
	(CNUAS_AETH_CODE_NAK | CNUAS_AETH_NAK_PSN_SEQ_ERR)
#define CNUAS_AETH_NAK_RKEY \
	(CNUAS_AETH_CODE_NAK | CNUAS_AETH_NAK_REM_ACC_ERR)

/*
 * RETH accessors.  cnuas_reth already declares the struct; these
 * inline helpers add cpu-order conversion the call sites used to
 * open-code.
 */
static inline u64 cnuas_reth_get_va(const struct cnuas_reth *r)
{
	return be64_to_cpu(r->va);
}

static inline u32 cnuas_reth_get_rkey(const struct cnuas_reth *r)
{
	return be32_to_cpu(r->rkey);
}

static inline u32 cnuas_reth_get_dma_length(const struct cnuas_reth *r)
{
	return be32_to_cpu(r->dma_length);
}

static inline void cnuas_reth_set(struct cnuas_reth *r, u64 va,
				   u32 rkey, u32 dma_length)
{
	r->va = cpu_to_be64(va);
	r->rkey = cpu_to_be32(rkey);
	r->dma_length = cpu_to_be32(dma_length);
}

/* Convenience predicates over a BTH opcode. */
static inline bool cnuas_op_is_read_resp(u8 op)
{
	return op >= CNUAS_OP_RC_RDMA_READ_RESP_FIRST &&
	       op <= CNUAS_OP_RC_RDMA_READ_RESP_ONLY;
}

static inline bool cnuas_op_is_send(u8 op)
{
	return op <= CNUAS_OP_RC_SEND_ONLY_IMM;
}

static inline bool cnuas_op_is_write(u8 op)
{
	return op >= CNUAS_OP_RC_RDMA_WRITE_FIRST &&
	       op <= CNUAS_OP_RC_RDMA_WRITE_ONLY_IMM;
}

static inline bool cnuas_op_carries_payload(u8 op)
{
	/* Everything except bare ACK/NAK and READ_REQ carries data. */
	return op != CNUAS_OP_RC_ACK &&
	       op != CNUAS_OP_RC_RDMA_READ_REQ;
}

#endif /* CNUAS_PROTO_H */
