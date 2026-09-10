#ifndef CNUAS_NET_H
#define CNUAS_NET_H

#include <linux/types.h>
#include <linux/netdevice.h>
#include <linux/notifier.h>
#include <linux/pci.h>

/*
 * PCI identity. Must match the emulated cnuas-vnic device in QEMU.
 *
 * EXPERIMENTAL IDs: Red Hat / Qumranet vendor (0x1af4) with a device ID from
 * the QEMU experimental range 1af4:10f0-10ff. Replace with an officially
 * assigned 1b36 device ID before upstream submission or product shipment.
 */
#define CNUAS_VENDOR_ID     0x1AF4
#define CNUAS_DEVICE_ID     0x10F0
#define CNUAS_MAX_FRAME     9216
/* BAR0 register window; lost in the Hi* -> Cnuas* rename. */
#define CNUAS_MMIO_SIZE     4096

#define REG_TX_ADDR_LO       0x00
#define REG_TX_ADDR_HI       0x04
#define REG_TX_LEN            0x08
#define REG_TX_DOORBELL       0x0C
#define REG_RX_ADDR_LO       0x10
#define REG_RX_ADDR_HI       0x14
#define REG_RX_LEN            0x18
#define REG_RX_STATUS         0x1C
#define REG_IRQ_STATUS        0x20
#define REG_IRQ_MASK          0x24
#define REG_LINK_STATUS       0x28
#define REG_MAC_LO            0x2C
#define REG_MAC_HI            0x30

#define IRQ_RX_COMPLETE      0x01
#define IRQ_TX_COMPLETE      0x02
#define IRQ_LINK_CHANGE      0x04
#define IRQ_ALL              (IRQ_RX_COMPLETE | IRQ_TX_COMPLETE | IRQ_LINK_CHANGE)

#define LINK_STATUS_UP       0x01
#define LINK_STATUS_DOWN     0x00

#define RX_STATUS_EMPTY      0x00
#define RX_STATUS_READY      0x01

#define CNUAS_DRV_NAME      "cnuas_net"
#define CNUAS_DRV_VERSION   "0.1.0"

struct cnuas_adapter {
	struct pci_dev *pdev;
	struct net_device *netdev;
	void __iomem *mmio;
	int irq;

	dma_addr_t tx_dma;
	void *tx_buf;

	dma_addr_t rx_dma;
	void *rx_buf;

	struct napi_struct napi;

	u64 tx_packets;
	u64 tx_bytes;
	u64 rx_packets;
	u64 rx_bytes;
	u64 tx_drops;
	u64 rx_drops;
};

static inline u32 cnuas_read(struct cnuas_adapter *adapter, u32 reg)
{
	return readl(adapter->mmio + reg);
}

static inline void cnuas_write(struct cnuas_adapter *adapter, u32 reg, u32 val)
{
	writel(val, adapter->mmio + reg);
}

/*
 * Inter-module glue between cnuas_net (datalink) and cnuas_ib
 * (verbs).  cnuas_net owns the primary adapter and exposes a
 * lookup hook; cnuas_ib calls it from .post_send to obtain the
 * struct net_device it should hand the skb to via dev_queue_xmit().
 *
 * Returns the first registered cnuas adapter or NULL if no
 * cnuas_net PCI device is currently bound.  Holding the returned
 * pointer is safe for the duration of an .post_send call because
 * the IB device is unregistered (which blocks new verbs ioctls)
 * before cnuas_net::remove() unregisters the adapter.
 */
struct cnuas_adapter *cnuas_net_get_primary_adapter(void);

/*
 * Receive-side dispatch.
 *
 * cnuas_net classifies each inbound frame in its NAPI poll and
 * invokes an atomic_notifier_chain so multiple consumers can
 * react to the same flow of frames.  Today the only subscriber is
 * cnuas_ib (claiming RoCEv2 frames on UDP/4791); future consumers
 * (telemetry, capture, secondary transports) plug in the same way.
 *
 * Subscribers register a notifier_block whose notifier_call
 * receives:
 *
 *   - val:    unused (pass 0)
 *   - v:      pointer to struct cnuas_rx_event
 *
 * The handler returns NOTIFY_STOP if it consumed the skb (in
 * which case it MUST set event->consumed = 1 and is responsible
 * for the skb's lifetime); NOTIFY_DONE / NOTIFY_OK otherwise.
 * Subscribers MUST NOT free the skb themselves on the
 * NOTIFY_DONE path -- the netdev's NAPI loop owns it.
 *
 * The handler runs in NAPI / softirq context: keep it short, no
 * sleeping, no GFP_KERNEL allocations.
 */
struct cnuas_rx_event {
	struct sk_buff *skb;	/* skb at L2 head when handed off       */
	u8  l3_proto;		/* IPPROTO_UDP / IPPROTO_TCP / 0        */
	__be16 l4_dport_be;	/* network-order; valid if l3_proto !=0 */
	u32 consumed:1;
};

int cnuas_net_rx_register(struct notifier_block *nb);
int cnuas_net_rx_unregister(struct notifier_block *nb);

#endif
