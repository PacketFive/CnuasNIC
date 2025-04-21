/* SPDX-License-Identifier: GPL-2.0 or BSD-3-Clause */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include "cnuas.h"

static void cnuas_free_context(struct ibv_context *ibv_ctx);

static int cnuas_query_device(struct ibv_context *ctx,
			       const struct ibv_query_device_ex_input *input,
			       struct ibv_device_attr_ex *attr,
			       size_t attr_size)
{
	struct ib_uverbs_ex_query_device_resp resp;
	size_t resp_size = sizeof(resp);

	return ibv_cmd_query_device_any(ctx, input, attr, attr_size,
					&resp, &resp_size);
}

static int cnuas_query_port(struct ibv_context *ctx, uint8_t port,
			     struct ibv_port_attr *attr)
{
	struct ibv_query_port cmd;

	memset(&cmd, 0, sizeof(cmd));
	return ibv_cmd_query_port(ctx, port, attr, &cmd, sizeof(cmd));
}

static struct ibv_pd *cnuas_alloc_pd(struct ibv_context *ctx)
{
	struct ibv_pd *pd;
	struct ibv_alloc_pd cmd;
	struct ib_uverbs_alloc_pd_resp resp;

	pd = calloc(1, sizeof(*pd));
	if (!pd)
		return NULL;

	if (ibv_cmd_alloc_pd(ctx, pd, &cmd, sizeof(cmd),
			     &resp, sizeof(resp))) {
		free(pd);
		return NULL;
	}
	return pd;
}

static int cnuas_dealloc_pd(struct ibv_pd *pd)
{
	int rv = ibv_cmd_dealloc_pd(pd);
	if (!rv)
		free(pd);
	return rv;
}

static struct ibv_mr *cnuas_reg_mr(struct ibv_pd *pd, void *addr,
				    size_t length, uint64_t hca_va,
				    int access)
{
	struct verbs_mr *vmr;
	struct ibv_reg_mr cmd;
	struct ib_uverbs_reg_mr_resp resp;
	int rv;

	vmr = calloc(1, sizeof(*vmr));
	if (!vmr)
		return NULL;

	rv = ibv_cmd_reg_mr(pd, addr, length, hca_va, access, vmr,
			    &cmd, sizeof(cmd), &resp, sizeof(resp));
	if (rv) {
		free(vmr);
		return NULL;
	}
	return &vmr->ibv_mr;
}

static int cnuas_dereg_mr(struct verbs_mr *vmr)
{
	int rv = ibv_cmd_dereg_mr(vmr);
	if (!rv)
		free(vmr);
	return rv;
}

static struct ibv_cq *cnuas_create_cq(struct ibv_context *ctx, int cqe,
				       struct ibv_comp_channel *channel,
				       int comp_vector)
{
	struct ibv_cq *cq;
	struct ibv_create_cq cmd;
	struct ib_uverbs_create_cq_resp resp;

	cq = calloc(1, sizeof(*cq));
	if (!cq)
		return NULL;

	if (ibv_cmd_create_cq(ctx, cqe, channel, comp_vector, cq,
			      &cmd, sizeof(cmd), &resp, sizeof(resp))) {
		free(cq);
		return NULL;
	}
	return cq;
}

static int cnuas_destroy_cq(struct ibv_cq *cq)
{
	int rv = ibv_cmd_destroy_cq(cq);
	if (!rv)
		free(cq);
	return rv;
}

static int cnuas_poll_cq(struct ibv_cq *cq, int ne, struct ibv_wc *wc)
{
	return ibv_cmd_poll_cq(cq, ne, wc);
}

static int cnuas_req_notify_cq(struct ibv_cq *cq, int solicited_only)
{
	return ibv_cmd_req_notify_cq(cq, solicited_only);
}

static struct ibv_qp *cnuas_create_qp(struct ibv_pd *pd,
				       struct ibv_qp_init_attr *attr)
{
	struct ibv_qp *qp;
	struct ibv_create_qp cmd;
	struct ib_uverbs_create_qp_resp resp;

	qp = calloc(1, sizeof(*qp));
	if (!qp)
		return NULL;

	if (ibv_cmd_create_qp(pd, qp, attr, &cmd, sizeof(cmd),
			      &resp, sizeof(resp))) {
		free(qp);
		return NULL;
	}
	return qp;
}

static int cnuas_modify_qp(struct ibv_qp *qp, struct ibv_qp_attr *attr,
			    int attr_mask)
{
	struct ibv_modify_qp cmd;

	return ibv_cmd_modify_qp(qp, attr, attr_mask, &cmd, sizeof(cmd));
}

static int cnuas_destroy_qp(struct ibv_qp *qp)
{
	int rv = ibv_cmd_destroy_qp(qp);
	if (!rv)
		free(qp);
	return rv;
}

static int cnuas_post_send(struct ibv_qp *qp, struct ibv_send_wr *wr,
			    struct ibv_send_wr **bad_wr)
{
	return ibv_cmd_post_send(qp, wr, bad_wr);
}

static int cnuas_post_recv(struct ibv_qp *qp, struct ibv_recv_wr *wr,
			    struct ibv_recv_wr **bad_wr)
{
	return ibv_cmd_post_recv(qp, wr, bad_wr);
}

/* ---- SRQ (cnuasnic-srq) ----------------------------------------------
 * Thin trampolines through ibv_cmd_*; the kernel does the ring
 * management and the WR dispatch.  See kernel cnuas_ib.c for the
 * server-side semantics (one SRQ per PD, multiple QPs draw from
 * the shared ring).
 */
struct cnuas_srq {
	struct ibv_srq ibv_srq;
};

static struct ibv_srq *cnuas_create_srq(struct ibv_pd *pd,
					 struct ibv_srq_init_attr *attr)
{
	struct cnuas_srq *srq;
	struct ibv_create_srq cmd;
	struct ib_uverbs_create_srq_resp resp;

	srq = calloc(1, sizeof(*srq));
	if (!srq)
		return NULL;
	if (ibv_cmd_create_srq(pd, &srq->ibv_srq, attr,
			       &cmd, sizeof(cmd),
			       &resp, sizeof(resp))) {
		free(srq);
		return NULL;
	}
	return &srq->ibv_srq;
}

static int cnuas_modify_srq(struct ibv_srq *srq,
			     struct ibv_srq_attr *attr, int attr_mask)
{
	struct ibv_modify_srq cmd;

	return ibv_cmd_modify_srq(srq, attr, attr_mask, &cmd, sizeof(cmd));
}

static int cnuas_query_srq(struct ibv_srq *srq, struct ibv_srq_attr *attr)
{
	struct ibv_query_srq cmd;

	return ibv_cmd_query_srq(srq, attr, &cmd, sizeof(cmd));
}

static int cnuas_destroy_srq(struct ibv_srq *ibv_srq)
{
	struct cnuas_srq *srq = container_of(ibv_srq, struct cnuas_srq,
					      ibv_srq);
	int rv = ibv_cmd_destroy_srq(ibv_srq);

	if (!rv)
		free(srq);
	return rv;
}

static int cnuas_post_srq_recv(struct ibv_srq *srq, struct ibv_recv_wr *wr,
				struct ibv_recv_wr **bad_wr)
{
	return ibv_cmd_post_srq_recv(srq, wr, bad_wr);
}

/* ---- AH (cnuasnic-ud-mcast) ----------------------------------------- */

static struct ibv_ah *cnuas_create_ah(struct ibv_pd *pd,
				       struct ibv_ah_attr *attr)
{
	struct ibv_ah *ah;
	struct ib_uverbs_create_ah_resp resp;

	ah = calloc(1, sizeof(*ah));
	if (!ah)
		return NULL;

	memset(&resp, 0, sizeof(resp));
	if (ibv_cmd_create_ah(pd, ah, attr, &resp, sizeof(resp))) {
		free(ah);
		return NULL;
	}
	return ah;
}

static int cnuas_destroy_ah(struct ibv_ah *ah)
{
	int rv = ibv_cmd_destroy_ah(ah);

	if (!rv)
		free(ah);
	return rv;
}

static int cnuas_attach_mcast(struct ibv_qp *qp, const union ibv_gid *gid,
			       uint16_t lid)
{
	return ibv_cmd_attach_mcast(qp, gid, lid);
}

static int cnuas_detach_mcast(struct ibv_qp *qp, const union ibv_gid *gid,
			       uint16_t lid)
{
	return ibv_cmd_detach_mcast(qp, gid, lid);
}

static const struct verbs_context_ops cnuas_ctx_ops = {
	.query_device_ex = cnuas_query_device,
	.query_port = cnuas_query_port,
	.alloc_pd = cnuas_alloc_pd,
	.dealloc_pd = cnuas_dealloc_pd,
	.reg_mr = cnuas_reg_mr,
	.dereg_mr = cnuas_dereg_mr,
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
	.create_ah = cnuas_create_ah,
	.destroy_ah = cnuas_destroy_ah,
	.attach_mcast = cnuas_attach_mcast,
	.detach_mcast = cnuas_detach_mcast,
	.free_context = cnuas_free_context,
};

static struct verbs_context *cnuas_alloc_context(struct ibv_device *ibdev,
						  int cmd_fd,
						  void *private_data)
{
	struct cnuas_context *hctx;
	struct ibv_get_context cmd;
	struct ib_uverbs_get_context_resp resp;

	hctx = verbs_init_and_alloc_context(ibdev, cmd_fd, hctx, vctx,
					    RDMA_DRIVER_CNUAS);
	if (!hctx)
		return NULL;

	if (ibv_cmd_get_context(&hctx->vctx, &cmd, sizeof(cmd),
				&resp, sizeof(resp))) {
		verbs_uninit_context(&hctx->vctx);
		free(hctx);
		return NULL;
	}

	verbs_set_ops(&hctx->vctx, &cnuas_ctx_ops);
	return &hctx->vctx;
}

static void cnuas_free_context(struct ibv_context *ibctx)
{
	struct cnuas_context *hctx =
		container_of(ibctx, struct cnuas_context, vctx.context);

	verbs_uninit_context(&hctx->vctx);
	free(hctx);
}

static struct verbs_device *cnuas_device_alloc(struct verbs_sysfs_dev *unused)
{
	struct cnuas_device *hdev = calloc(1, sizeof(*hdev));
	return hdev ? &hdev->ibv_dev : NULL;
}

static void cnuas_device_free(struct verbs_device *vdev)
{
	struct cnuas_device *hdev =
		container_of(vdev, struct cnuas_device, ibv_dev);
	free(hdev);
}

static const struct verbs_match_ent cnuas_table[] = {
	VERBS_DRIVER_ID(RDMA_DRIVER_CNUAS),
	{},
};

static const struct verbs_device_ops cnuas_dev_ops = {
	.name = "cnuas",
	.match_min_abi_version = CNUAS_ABI_VERSION,
	.match_max_abi_version = CNUAS_ABI_VERSION,
	.match_table = cnuas_table,
	.alloc_device = cnuas_device_alloc,
	.uninit_device = cnuas_device_free,
	.alloc_context = cnuas_alloc_context,
};

PROVIDER_DRIVER(cnuas, cnuas_dev_ops);
