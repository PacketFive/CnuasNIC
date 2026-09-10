#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <errno.h>

#include <infiniband/driver.h>
#include <infiniband/verbs.h>

/*
 * PCI identity. Must match the emulated cnuas-vnic device in QEMU.
 * EXPERIMENTAL IDs (QEMU 1af4:10f0-10ff range); replace with an assigned
 * 1b36 device ID before upstream submission or product shipment.
 */
#define CNUAS_VENDOR_ID     0x1AF4
#define CNUAS_DEVICE_ID     0x10F0
#define CNUAS_ABI_VERSION   1

struct cnuas_context {
	struct verbs_context vctx;
};

struct cnuas_pd {
	struct ibv_pd ibpd;
};

struct cnuas_cq {
	struct ibv_cq ibcq;
};

struct cnuas_qp {
	struct ibv_qp ibqp;
};

struct cnuas_mr {
	struct verbs_mr vmr;
};

struct cnuas_srq {
	struct ibv_srq ibsrq;
};

static int cnuas_query_device(struct ibv_context *ctx,
			       const struct ibv_query_device_ex_input *input,
			       struct ibv_device_attr_ex *attr,
			       size_t attr_size)
{
	struct ib_uverbs_ex_query_device_resp resp;
	size_t resp_size = sizeof(resp);
	int ret;

	ret = ibv_cmd_query_device_any(ctx, input, attr, attr_size,
				       &resp, &resp_size);
	return ret;
}

static int cnuas_query_port(struct ibv_context *ctx, uint8_t port_num,
			     struct ibv_port_attr *attr)
{
	struct ibv_query_port cmd;

	return ibv_cmd_query_port(ctx, port_num, attr, &cmd, sizeof(cmd));
}

static struct ibv_pd *cnuas_alloc_pd(struct ibv_context *ctx)
{
	struct cnuas_pd *pd;
	struct ibv_alloc_pd cmd;
	struct ib_uverbs_alloc_pd_resp resp;

	pd = calloc(1, sizeof(*pd));
	if (!pd)
		return NULL;

	if (ibv_cmd_alloc_pd(ctx, &pd->ibpd, &cmd, sizeof(cmd),
			     &resp, sizeof(resp))) {
		free(pd);
		return NULL;
	}

	return &pd->ibpd;
}

static int cnuas_dealloc_pd(struct ibv_pd *ibpd)
{
	struct cnuas_pd *pd = container_of(ibpd, struct cnuas_pd, ibpd);
	int ret;

	ret = ibv_cmd_dealloc_pd(ibpd);
	if (!ret)
		free(pd);
	return ret;
}

static struct ibv_cq *cnuas_create_cq(struct ibv_context *ctx, int cqe,
					struct ibv_comp_channel *channel,
					int comp_vector)
{
	struct cnuas_cq *cq;
	struct ibv_create_cq cmd;
	struct ib_uverbs_create_cq_resp resp;

	cq = calloc(1, sizeof(*cq));
	if (!cq)
		return NULL;

	if (ibv_cmd_create_cq(ctx, cqe, channel, comp_vector,
			      &cq->ibcq, &cmd, sizeof(cmd),
			      &resp, sizeof(resp))) {
		free(cq);
		return NULL;
	}

	return &cq->ibcq;
}

static int cnuas_destroy_cq(struct ibv_cq *ibcq)
{
	struct cnuas_cq *cq = container_of(ibcq, struct cnuas_cq, ibcq);
	int ret;

	ret = ibv_cmd_destroy_cq(ibcq);
	if (!ret)
		free(cq);
	return ret;
}

static int cnuas_poll_cq(struct ibv_cq *ibcq, int ne, struct ibv_wc *wc)
{
	return ibv_cmd_poll_cq(ibcq, ne, wc);
}

static int cnuas_req_notify_cq(struct ibv_cq *ibcq, int solicited_only)
{
	return ibv_cmd_req_notify_cq(ibcq, solicited_only);
}

static struct ibv_qp *cnuas_create_qp(struct ibv_pd *pd,
					struct ibv_qp_init_attr *attr)
{
	struct cnuas_qp *qp;
	struct ibv_create_qp cmd;
	struct ib_uverbs_create_qp_resp resp;

	qp = calloc(1, sizeof(*qp));
	if (!qp)
		return NULL;

	if (ibv_cmd_create_qp(pd, &qp->ibqp, attr,
			      &cmd, sizeof(cmd),
			      &resp, sizeof(resp))) {
		free(qp);
		return NULL;
	}

	return &qp->ibqp;
}

static int cnuas_modify_qp(struct ibv_qp *ibqp, struct ibv_qp_attr *attr,
			     int attr_mask)
{
	struct ibv_modify_qp cmd;

	return ibv_cmd_modify_qp(ibqp, attr, attr_mask, &cmd, sizeof(cmd));
}

static int cnuas_destroy_qp(struct ibv_qp *ibqp)
{
	struct cnuas_qp *qp = container_of(ibqp, struct cnuas_qp, ibqp);
	int ret;

	ret = ibv_cmd_destroy_qp(ibqp);
	if (!ret)
		free(qp);
	return ret;
}

static int cnuas_post_send(struct ibv_qp *ibqp, struct ibv_send_wr *wr,
			    struct ibv_send_wr **bad_wr)
{
	return ibv_cmd_post_send(ibqp, wr, bad_wr);
}

static int cnuas_post_recv(struct ibv_qp *ibqp, struct ibv_recv_wr *wr,
			    struct ibv_recv_wr **bad_wr)
{
	return ibv_cmd_post_recv(ibqp, wr, bad_wr);
}

static struct ibv_mr *cnuas_reg_mr(struct ibv_pd *pd, void *addr,
				    size_t length, uint64_t hca_va,
				    int access)
{
	struct cnuas_mr *mr;
	struct ibv_reg_mr cmd;
	struct ib_uverbs_reg_mr_resp resp;
	int ret;

	mr = calloc(1, sizeof(*mr));
	if (!mr)
		return NULL;

	ret = ibv_cmd_reg_mr(pd, addr, length, hca_va, access,
			     &mr->vmr, &cmd, sizeof(cmd),
			     &resp, sizeof(resp));
	if (ret) {
		free(mr);
		return NULL;
	}

	return &mr->vmr.ibv_mr;
}

static int cnuas_dereg_mr(struct verbs_mr *vmr)
{
	struct cnuas_mr *mr = container_of(vmr, struct cnuas_mr, vmr);
	int ret;

	ret = ibv_cmd_dereg_mr(vmr);
	if (!ret)
		free(mr);
	return ret;
}

/* SRQ thin wrappers: the kernel does the work; we just allocate
 * the user-space ibv_srq handle and forward each verb through the
 * standard ibv_cmd_* trampoline. */

static struct ibv_srq *cnuas_create_srq(struct ibv_pd *pd,
					 struct ibv_srq_init_attr *attr)
{
	struct cnuas_srq *srq;
	struct ibv_create_srq cmd;
	struct ib_uverbs_create_srq_resp resp;

	srq = calloc(1, sizeof(*srq));
	if (!srq)
		return NULL;
	if (ibv_cmd_create_srq(pd, &srq->ibsrq, attr,
			       &cmd, sizeof(cmd),
			       &resp, sizeof(resp))) {
		free(srq);
		return NULL;
	}
	return &srq->ibsrq;
}

static int cnuas_modify_srq(struct ibv_srq *ibsrq,
			     struct ibv_srq_attr *attr, int attr_mask)
{
	struct ibv_modify_srq cmd;

	return ibv_cmd_modify_srq(ibsrq, attr, attr_mask,
				  &cmd, sizeof(cmd));
}

static int cnuas_query_srq(struct ibv_srq *ibsrq, struct ibv_srq_attr *attr)
{
	struct ibv_query_srq cmd;

	return ibv_cmd_query_srq(ibsrq, attr, &cmd, sizeof(cmd));
}

static int cnuas_destroy_srq(struct ibv_srq *ibsrq)
{
	struct cnuas_srq *srq = container_of(ibsrq, struct cnuas_srq, ibsrq);
	int ret;

	ret = ibv_cmd_destroy_srq(ibsrq);
	if (!ret)
		free(srq);
	return ret;
}

static int cnuas_post_srq_recv(struct ibv_srq *ibsrq,
				struct ibv_recv_wr *wr,
				struct ibv_recv_wr **bad_wr)
{
	return ibv_cmd_post_srq_recv(ibsrq, wr, bad_wr);
}

static const struct verbs_context_ops cnuas_ctx_ops = {
	.query_device_ex = cnuas_query_device,
	.query_port = cnuas_query_port,
	.alloc_pd = cnuas_alloc_pd,
	.dealloc_pd = cnuas_dealloc_pd,
	.create_cq = cnuas_create_cq,
	.destroy_cq = cnuas_destroy_cq,
	.poll_cq = cnuas_poll_cq,
	.req_notify_cq = cnuas_req_notify_cq,
	.create_qp = cnuas_create_qp,
	.modify_qp = cnuas_modify_qp,
	.destroy_qp = cnuas_destroy_qp,
	.post_send = cnuas_post_send,
	.post_recv = cnuas_post_recv,
	.create_srq = cnuas_create_srq,
	.modify_srq = cnuas_modify_srq,
	.query_srq = cnuas_query_srq,
	.destroy_srq = cnuas_destroy_srq,
	.post_srq_recv = cnuas_post_srq_recv,
	.reg_mr = cnuas_reg_mr,
	.dereg_mr = cnuas_dereg_mr,
};

static struct verbs_context *cnuas_alloc_context(struct ibv_device *ibdev,
						  int cmd_fd,
						  void *private_data)
{
	struct cnuas_context *ctx;
	struct ibv_get_context cmd;
	struct ib_uverbs_get_context_resp resp;

	ctx = verbs_init_and_alloc_context(ibdev, cmd_fd, ctx, vctx,
					   RDMA_DRIVER_UNKNOWN);
	if (!ctx)
		return NULL;

	if (ibv_cmd_get_context(&ctx->vctx, &cmd, sizeof(cmd),
				&resp, sizeof(resp))) {
		verbs_uninit_context(&ctx->vctx);
		free(ctx);
		return NULL;
	}

	verbs_set_ops(&ctx->vctx, &cnuas_ctx_ops);

	return &ctx->vctx;
}

static void cnuas_free_context(struct ibv_context *ibctx)
{
	struct cnuas_context *ctx =
		container_of(ibctx, struct cnuas_context, vctx.context);

	verbs_uninit_context(&ctx->vctx);
	free(ctx);
}

static const struct verbs_match_ent cnuas_table[] = {
	VERBS_DRIVER_ID(RDMA_DRIVER_UNKNOWN),
	VERBS_PCI_MATCH(CNUAS_VENDOR_ID, CNUAS_DEVICE_ID, NULL),
	{},
};

static const struct verbs_device_ops cnuas_dev_ops = {
	.name = "cnuas",
	.match_min_abi_version = CNUAS_ABI_VERSION,
	.match_max_abi_version = CNUAS_ABI_VERSION,
	.match_table = cnuas_table,
	.alloc_context = cnuas_alloc_context,
};

PROVIDER_DRIVER(cnuas, cnuas_dev_ops);
