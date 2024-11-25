#include <linux/module.h>
#include <linux/slab.h>
#include <rdma/ib_verbs.h>
#include <rdma/ib_user_verbs.h>
#include <rdma/ib_umem.h>
#include <rdma/ib_mad.h>

#include "cnuas_ib.h"

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("PacketFive / Project Cnuas");
MODULE_DESCRIPTION("Cnuas RoCE-IB-vNIC RDMA driver");
MODULE_VERSION(CNUAS_IB_DRV_VERSION);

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
	attr->max_qp_rd_atom = 1;
	attr->max_qp_init_rd_atom = 1;
	attr->atomic_cap = IB_ATOMIC_NONE;
	attr->max_pkeys = 1;

	return 0;
}

static int cnuas_query_port(struct ib_device *ibdev, u32 port_num,
			     struct ib_port_attr *attr)
{
	struct cnuas_dev *dev = to_cnuas_dev(ibdev);
	bool link_up = dev->netdev ? netif_carrier_ok(dev->netdev) : false;

	memset(attr, 0, sizeof(*attr));
	attr->state = link_up ? IB_PORT_ACTIVE : IB_PORT_DOWN;
	attr->max_mtu = IB_MTU_4096;
	attr->active_mtu = IB_MTU_4096;
	attr->lid = dev->lid;
	attr->sm_lid = 1;
	attr->lmc = 0;
	attr->max_msg_sz = CNUAS_MAX_FRAME;
	attr->pkey_tbl_len = 1;
	attr->gid_tbl_len = 1;
	attr->port_cap_flags = IB_PORT_CM_SUP | IB_PORT_REINIT_SUP;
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

static int cnuas_query_pkey(struct ib_device *ibdev, u32 port_num,
			     u16 index, u16 *pkey)
{
	if (index != 0)
		return -EINVAL;

	*pkey = 0xFFFF;
	return 0;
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

static void cnuas_cq_add_entry(struct cnuas_cq *cq, u32 qp_num,
				u64 wr_id, u32 byte_len,
				enum ib_wc_status status,
				enum ib_wc_opcode opcode)
{
	struct cnuas_cqe *entry;
	unsigned long flags;

	spin_lock_irqsave(&cq->lock, flags);

	entry = &cq->entries[cq->tail % cq->num_entries];
	entry->qp_num = qp_num;
	entry->wr_id_lo = lower_32_bits(wr_id);
	entry->wr_id_hi = upper_32_bits(wr_id);
	entry->byte_len = byte_len;
	entry->status = status;
	entry->opcode = opcode;
	cq->tail++;

	spin_unlock_irqrestore(&cq->lock, flags);
}

static int cnuas_create_cq(struct ib_cq *ibcq,
			    const struct ib_cq_init_attr *attr,
			    struct uverbs_attr_bundle *attrs)
{
	struct cnuas_cq *cq = to_cnuas_cq(ibcq);
	u32 num_entries = attr->cqe;

	if (num_entries > CNUAS_MAX_CQE)
		return -EINVAL;

	num_entries = roundup_pow_of_two(num_entries);

	cq->entries = kcalloc(num_entries, sizeof(struct cnuas_cqe), GFP_KERNEL);
	if (!cq->entries)
		return -ENOMEM;

	cq->num_entries = num_entries;
	cq->head = 0;
	cq->tail = 0;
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
	unsigned long flags;
	int polled = 0;

	spin_lock_irqsave(&cq->lock, flags);

	while (polled < num_entries && cq->head != cq->tail) {
		struct cnuas_cqe *entry = &cq->entries[cq->head % cq->num_entries];

		wc[polled].wr_id = ((u64)entry->wr_id_hi << 32) | entry->wr_id_lo;
		wc[polled].status = entry->status;
		wc[polled].opcode = entry->opcode;
		wc[polled].byte_len = entry->byte_len;
		wc[polled].qp = NULL;
		wc[polled].src_qp = entry->qp_num;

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

	if (attr->qp_type != IB_QPT_RC &&
	    attr->qp_type != IB_QPT_UD)
		return -EOPNOTSUPP;

	if (attr->cap.max_send_wr > CNUAS_MAX_QP_WR ||
	    attr->cap.max_recv_wr > CNUAS_MAX_QP_WR)
		return -EINVAL;

	qp->dev = dev;
	qp->send_cq = to_cnuas_cq(attr->send_cq);
	qp->recv_cq = to_cnuas_cq(attr->recv_cq);
	qp->qp_type = attr->qp_type;
	qp->state = CNUAS_QP_STATE_RESET;

	spin_lock_init(&qp->sq_lock);
	spin_lock_init(&qp->rq_lock);

	spin_lock(&dev->qp_lock);
	qp->qp_num = dev->next_qp_num++;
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
				qp->dest_lid = attr->ah_attr.ib.dlid;
			}
			break;
		case IB_QPS_RTS:
			qp->state = CNUAS_QP_STATE_RTS;
			break;
		case IB_QPS_ERR:
			qp->state = CNUAS_QP_STATE_ERROR;
			break;
		default:
			return -EINVAL;
		}
	}

	return 0;
}

static int cnuas_destroy_qp(struct ib_qp *ibqp, struct ib_udata *udata)
{
	return 0;
}

static int cnuas_post_send(struct ib_qp *ibqp,
			    const struct ib_send_wr *wr,
			    const struct ib_send_wr **bad_wr)
{
	struct cnuas_qp *qp = to_cnuas_qp(ibqp);
	struct cnuas_dev *dev = qp->dev;
	struct cnuas_adapter *adapter = dev->adapter;
	unsigned long flags;

	if (qp->state != CNUAS_QP_STATE_RTS) {
		*bad_wr = wr;
		return -EINVAL;
	}

	spin_lock_irqsave(&qp->sq_lock, flags);

	while (wr) {
		struct sk_buff *skb;
		u32 payload_len = 0;
		int i;

		for (i = 0; i < wr->num_sge; i++)
			payload_len += wr->sg_list[i].length;

		skb = netdev_alloc_skb(adapter->netdev, payload_len + 64);
		if (!skb) {
			*bad_wr = wr;
			spin_unlock_irqrestore(&qp->sq_lock, flags);
			return -ENOMEM;
		}

		skb_reserve(skb, 64);

		for (i = 0; i < wr->num_sge; i++) {
			void *src = (void *)(unsigned long)wr->sg_list[i].addr;
			skb_put_data(skb, src, wr->sg_list[i].length);
		}

		dev_queue_xmit(skb);

		cnuas_cq_add_entry(qp->send_cq, qp->qp_num, wr->wr_id,
				    payload_len, IB_WC_SUCCESS, IB_WC_SEND);

		wr = wr->next;
	}

	spin_unlock_irqrestore(&qp->sq_lock, flags);
	return 0;
}

static int cnuas_post_recv(struct ib_qp *ibqp,
			    const struct ib_recv_wr *wr,
			    const struct ib_recv_wr **bad_wr)
{
	return 0;
}

static struct ib_mr *cnuas_reg_user_mr(struct ib_pd *ibpd, u64 start,
					u64 length, u64 virt_addr,
					int access, struct ib_udata *udata)
{
	struct cnuas_mr *mr;
	struct ib_umem *umem;

	mr = kzalloc(sizeof(*mr), GFP_KERNEL);
	if (!mr)
		return ERR_PTR(-ENOMEM);

	umem = ib_umem_get(ibpd->device, start, length, access);
	if (IS_ERR(umem)) {
		kfree(mr);
		return ERR_CAST(umem);
	}

	mr->umem = umem;
	mr->iova = virt_addr;
	mr->length = length;

	mr->lkey = (u32)(unsigned long)mr;
	mr->rkey = mr->lkey;

	mr->ibmr.lkey = mr->lkey;
	mr->ibmr.rkey = mr->rkey;

	return &mr->ibmr;
}

static int cnuas_dereg_mr(struct ib_mr *ibmr, struct ib_udata *udata)
{
	struct cnuas_mr *mr = to_cnuas_mr(ibmr);

	if (mr->umem)
		ib_umem_release(mr->umem);

	kfree(mr);
	return 0;
}

static int cnuas_get_port_immutable(struct ib_device *ibdev, u32 port_num,
				     struct ib_port_immutable *immutable)
{
	immutable->pkey_tbl_len = 1;
	immutable->gid_tbl_len = 1;
	immutable->core_cap_flags = RDMA_CORE_PORT_IBA_ROCE_UDP_ENCAP |
				    RDMA_CORE_PORT_IBA_IB;
	immutable->max_mad_size = IB_MGMT_MAD_SIZE;

	return 0;
}

static const struct ib_device_ops cnuas_ib_ops = {
	.owner = THIS_MODULE,
	.driver_id = RDMA_DRIVER_UNKNOWN,
	.uverbs_abi_ver = CNUAS_ABI_VERSION,

	.query_device = cnuas_query_device,
	.query_port = cnuas_query_port,
	.query_gid = cnuas_query_gid,
	.query_pkey = cnuas_query_pkey,
	.get_port_immutable = cnuas_get_port_immutable,

	.alloc_ucontext = cnuas_alloc_ucontext,
	.dealloc_ucontext = cnuas_dealloc_ucontext,

	.alloc_pd = cnuas_alloc_pd,
	.dealloc_pd = cnuas_dealloc_pd,

	.create_qp = cnuas_create_qp,
	.modify_qp = cnuas_modify_qp,
	.destroy_qp = cnuas_destroy_qp,

	.create_cq = cnuas_create_cq,
	.destroy_cq = cnuas_destroy_cq,
	.poll_cq = cnuas_poll_cq,
	.req_notify_cq = cnuas_req_notify_cq,

	.reg_user_mr = cnuas_reg_user_mr,
	.dereg_mr = cnuas_dereg_mr,

	.post_send = cnuas_post_send,
	.post_recv = cnuas_post_recv,

	INIT_RDMA_OBJ_SIZE(ib_ucontext, cnuas_ucontext, ibucontext),
	INIT_RDMA_OBJ_SIZE(ib_pd, cnuas_pd, ibpd),
	INIT_RDMA_OBJ_SIZE(ib_cq, cnuas_cq, ibcq),
	INIT_RDMA_OBJ_SIZE(ib_qp, cnuas_qp, ibqp),
};

static struct cnuas_dev *cnuas_dev_instance;

static int __init cnuas_ib_init(void)
{
	struct cnuas_dev *dev;
	int ret;

	dev = ib_alloc_device(cnuas_dev, ibdev);
	if (!dev)
		return -ENOMEM;

	dev->lid = 1;
	dev->node_guid = 0x0248434149000001ULL;
	memset(&dev->gid, 0, sizeof(dev->gid));
	dev->gid.global.subnet_prefix = cpu_to_be64(0xfe80000000000000ULL);
	dev->gid.global.interface_id = cpu_to_be64(dev->node_guid);

	spin_lock_init(&dev->qp_lock);
	dev->next_qp_num = 1;
	spin_lock_init(&dev->cq_lock);

	dev->ibdev.node_type = RDMA_NODE_IB_CA;
	dev->ibdev.phys_port_cnt = 1;
	dev->ibdev.num_comp_vectors = 1;
	dev->ibdev.node_guid = cpu_to_be64(dev->node_guid);
	dev->ibdev.dev.parent = NULL;

	ib_set_device_ops(&dev->ibdev, &cnuas_ib_ops);

	ret = ib_register_device(&dev->ibdev, CNUAS_IB_DRV_NAME, NULL);
	if (ret) {
		ib_dealloc_device(&dev->ibdev);
		return ret;
	}

	cnuas_dev_instance = dev;
	pr_info("cnuas_ib: registered IB device\n");

	return 0;
}

static void __exit cnuas_ib_exit(void)
{
	if (cnuas_dev_instance) {
		ib_unregister_device(&cnuas_dev_instance->ibdev);
		ib_dealloc_device(&cnuas_dev_instance->ibdev);
		cnuas_dev_instance = NULL;
	}

	pr_info("cnuas_ib: unregistered\n");
}

module_init(cnuas_ib_init);
module_exit(cnuas_ib_exit);
