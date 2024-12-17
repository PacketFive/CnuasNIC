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

#endif /* CNUAS_PROTO_H */
