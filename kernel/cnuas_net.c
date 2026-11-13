#include <linux/module.h>
#include <linux/pci.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/interrupt.h>
#include <linux/dma-mapping.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>

#include "cnuas_net.h"

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("PacketFive / Project Cnuas");
MODULE_DESCRIPTION("Cnuas RoCE-IB-vNIC network driver");
MODULE_VERSION(CNUAS_DRV_VERSION);

/*
 * Primary-adapter registry.
 *
 * Cnuas is single-fabric in v1: every guest VM gets exactly one
 * cnuas-vnic PCI device, and the IB driver (cnuas_ib.ko) needs a
 * stable pointer to that adapter's net_device to put RoCEv2 frames
 * onto the wire from .post_send.  We expose the binding through a
 * tiny EXPORT_SYMBOL_GPL accessor rather than a notifier chain
 * because there is at most one consumer.
 *
 * Lifecycle: assigned in cnuas_probe() under the rtnl-lock-free
 * order constraint that PCI probe is already serialised by the PCI
 * core; cleared in cnuas_remove() before the netdev is freed.
 * The IB module is expected to unregister its verbs device (which
 * blocks new ioctls) before this pointer disappears.
 */
static struct cnuas_adapter *cnuas_primary_adapter;

struct cnuas_adapter *cnuas_net_get_primary_adapter(void)
{
	return READ_ONCE(cnuas_primary_adapter);
}
EXPORT_SYMBOL_GPL(cnuas_net_get_primary_adapter);

/*
 * RX dispatch chain.  Plural consumers register a notifier_block
 * here; cnuas_poll() classifies each inbound frame once and
 * invokes the chain in atomic_notifier order (LIFO).  Today the
 * only registered subscriber is cnuas_ib (claiming RoCEv2);
 * telemetry / capture / future transports plug in identically.
 */
static ATOMIC_NOTIFIER_HEAD(cnuas_rx_chain);

int cnuas_net_rx_register(struct notifier_block *nb)
{
	return atomic_notifier_chain_register(&cnuas_rx_chain, nb);
}
EXPORT_SYMBOL_GPL(cnuas_net_rx_register);

int cnuas_net_rx_unregister(struct notifier_block *nb)
{
	return atomic_notifier_chain_unregister(&cnuas_rx_chain, nb);
}
EXPORT_SYMBOL_GPL(cnuas_net_rx_unregister);

/*
 * Classify @skb at L3/L4 just deep enough that subscribers can
 * filter by (proto, dport) without re-parsing.  Touches packet
 * data only via skb->data; safe because cnuas_poll() owns the
 * skb at this point.
 */
static void cnuas_rx_classify(const struct sk_buff *skb,
			       struct cnuas_rx_event *ev)
{
	const struct ethhdr *eth;
	const struct iphdr *iph;
	const struct udphdr *udph;
	const struct tcphdr *tcph;
	__be16 etype;

	ev->l3_proto = 0;
	ev->l4_dport_be = 0;

	if (skb->len < ETH_HLEN)
		return;

	eth = (const struct ethhdr *)skb->data;
	etype = eth->h_proto;
	if (etype != htons(ETH_P_IP))
		return;

	if (skb->len < ETH_HLEN + sizeof(*iph))
		return;
	iph = (const struct iphdr *)(skb->data + ETH_HLEN);
	if (iph->version != 4 || iph->ihl < 5)
		return;
	ev->l3_proto = iph->protocol;

	if (iph->protocol == IPPROTO_UDP) {
		size_t l4 = ETH_HLEN + ((size_t)iph->ihl) * 4;

		if (skb->len < l4 + sizeof(*udph))
			return;
		udph = (const struct udphdr *)(skb->data + l4);
		ev->l4_dport_be = udph->dest;
	} else if (iph->protocol == IPPROTO_TCP) {
		size_t l4 = ETH_HLEN + ((size_t)iph->ihl) * 4;

		if (skb->len < l4 + sizeof(*tcph))
			return;
		tcph = (const struct tcphdr *)(skb->data + l4);
		ev->l4_dport_be = tcph->dest;
	}
}

static const struct pci_device_id cnuas_pci_ids[] = {
	{ PCI_DEVICE(CNUAS_VENDOR_ID, CNUAS_DEVICE_ID) },
	{ 0 },
};
MODULE_DEVICE_TABLE(pci, cnuas_pci_ids);

static netdev_tx_t cnuas_xmit(struct sk_buff *skb, struct net_device *netdev)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);
	u32 len = skb->len;

	if (len > CNUAS_MAX_FRAME) {
		dev_kfree_skb_any(skb);
		adapter->tx_drops++;
		return NETDEV_TX_OK;
	}

	memcpy(adapter->tx_buf, skb->data, len);

	cnuas_write(adapter, REG_TX_ADDR_LO, lower_32_bits(adapter->tx_dma));
	cnuas_write(adapter, REG_TX_ADDR_HI, upper_32_bits(adapter->tx_dma));
	cnuas_write(adapter, REG_TX_LEN, len);
	cnuas_write(adapter, REG_TX_DOORBELL, 1);
	/*
	 * MMIO writes are posted. Read back to make sure the device has
	 * consumed tx_buf before the next frame overwrites it.
	 */
	cnuas_read(adapter, REG_IRQ_STATUS);

	adapter->tx_packets++;
	adapter->tx_bytes += len;

	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static int cnuas_poll(struct napi_struct *napi, int budget)
{
	struct cnuas_adapter *adapter =
		container_of(napi, struct cnuas_adapter, napi);
	struct net_device *netdev = adapter->netdev;
	int work_done = 0;

	while (work_done < budget) {
		u32 status = cnuas_read(adapter, REG_RX_STATUS);
		u32 len;
		struct sk_buff *skb;

		if (status != RX_STATUS_READY)
			break;

		len = cnuas_read(adapter, REG_RX_LEN);
		if (len == 0 || len > CNUAS_MAX_FRAME) {
			cnuas_write(adapter, REG_RX_STATUS, 0);
			adapter->rx_drops++;
			work_done++;
			continue;
		}

		skb = netdev_alloc_skb_ip_align(netdev, len);
		if (!skb) {
			cnuas_write(adapter, REG_RX_STATUS, 0);
			adapter->rx_drops++;
			work_done++;
			continue;
		}

		memcpy(skb_put(skb, len), adapter->rx_buf, len);

		/* Pre-Linux-IP-stack hand-off: subscribers (cnuas_ib
		 * etc.) may claim this skb based on the classified
		 * tuple.  Returning NOTIFY_STOP with consumed=1 means
		 * the subscriber owns the skb from here on.
		 */
		{
			struct cnuas_rx_event ev = { .skb = skb };
			int rc;

			cnuas_rx_classify(skb, &ev);
			rc = atomic_notifier_call_chain(&cnuas_rx_chain, 0,
							&ev);
			if ((rc & NOTIFY_STOP_MASK) && ev.consumed) {
				adapter->rx_packets++;
				adapter->rx_bytes += len;
				cnuas_write(adapter, REG_RX_STATUS, 0);
				work_done++;
				continue;
			}
		}

		skb->protocol = eth_type_trans(skb, netdev);

		napi_gro_receive(napi, skb);

		adapter->rx_packets++;
		adapter->rx_bytes += len;

		cnuas_write(adapter, REG_RX_STATUS, 0);
		work_done++;
	}

	if (work_done < budget) {
		napi_complete_done(napi, work_done);
		cnuas_write(adapter, REG_IRQ_MASK, IRQ_ALL);
	}

	return work_done;
}

static irqreturn_t cnuas_irq_handler(int irq, void *data)
{
	struct cnuas_adapter *adapter = data;
	u32 status = cnuas_read(adapter, REG_IRQ_STATUS);

	if (!status)
		return IRQ_NONE;

	cnuas_write(adapter, REG_IRQ_STATUS, status);

	if (status & IRQ_RX_COMPLETE) {
		cnuas_write(adapter, REG_IRQ_MASK, IRQ_TX_COMPLETE | IRQ_LINK_CHANGE);
		napi_schedule(&adapter->napi);
	}

	if (status & IRQ_LINK_CHANGE) {
		u32 link = cnuas_read(adapter, REG_LINK_STATUS);
		if (link == LINK_STATUS_UP)
			netif_carrier_on(adapter->netdev);
		else
			netif_carrier_off(adapter->netdev);
	}

	return IRQ_HANDLED;
}

static int cnuas_open(struct net_device *netdev)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);
	u32 link;

	cnuas_write(adapter, REG_RX_ADDR_LO, lower_32_bits(adapter->rx_dma));
	cnuas_write(adapter, REG_RX_ADDR_HI, upper_32_bits(adapter->rx_dma));

	napi_enable(&adapter->napi);

	cnuas_write(adapter, REG_IRQ_MASK, IRQ_ALL);

	link = cnuas_read(adapter, REG_LINK_STATUS);
	if (link == LINK_STATUS_UP)
		netif_carrier_on(netdev);
	else
		netif_carrier_off(netdev);

	netif_start_queue(netdev);
	return 0;
}

static int cnuas_close(struct net_device *netdev)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);

	netif_stop_queue(netdev);
	cnuas_write(adapter, REG_IRQ_MASK, 0);
	napi_disable(&adapter->napi);
	netif_carrier_off(netdev);

	return 0;
}

static void cnuas_get_stats64(struct net_device *netdev,
			       struct rtnl_link_stats64 *stats)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);

	stats->tx_packets = adapter->tx_packets;
	stats->tx_bytes = adapter->tx_bytes;
	stats->rx_packets = adapter->rx_packets;
	stats->rx_bytes = adapter->rx_bytes;
	stats->tx_dropped = adapter->tx_drops;
	stats->rx_dropped = adapter->rx_drops;
}

static const struct net_device_ops cnuas_netdev_ops = {
	.ndo_open = cnuas_open,
	.ndo_stop = cnuas_close,
	.ndo_start_xmit = cnuas_xmit,
	.ndo_get_stats64 = cnuas_get_stats64,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static void cnuas_get_drvinfo(struct net_device *netdev,
			       struct ethtool_drvinfo *info)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);

	strscpy(info->driver, CNUAS_DRV_NAME, sizeof(info->driver));
	strscpy(info->version, CNUAS_DRV_VERSION, sizeof(info->version));
	strscpy(info->bus_info, pci_name(adapter->pdev), sizeof(info->bus_info));
}

static u32 cnuas_get_link(struct net_device *netdev)
{
	return netif_carrier_ok(netdev);
}

static int cnuas_get_link_ksettings(struct net_device *netdev,
				     struct ethtool_link_ksettings *cmd)
{
	cmd->base.speed = 100000;
	cmd->base.duplex = DUPLEX_FULL;
	cmd->base.autoneg = AUTONEG_DISABLE;
	cmd->base.port = PORT_OTHER;
	return 0;
}

static const char cnuas_stats_strings[][ETH_GSTRING_LEN] = {
	"tx_packets",
	"tx_bytes",
	"rx_packets",
	"rx_bytes",
	"tx_drops",
	"rx_drops",
};

#define CNUAS_NUM_STATS ARRAY_SIZE(cnuas_stats_strings)

static void cnuas_get_strings(struct net_device *netdev, u32 stringset,
			       u8 *data)
{
	if (stringset == ETH_SS_STATS)
		memcpy(data, cnuas_stats_strings, sizeof(cnuas_stats_strings));
}

static int cnuas_get_sset_count(struct net_device *netdev, int sset)
{
	if (sset == ETH_SS_STATS)
		return CNUAS_NUM_STATS;
	return -EOPNOTSUPP;
}

static void cnuas_get_ethtool_stats(struct net_device *netdev,
				     struct ethtool_stats *stats, u64 *data)
{
	struct cnuas_adapter *adapter = netdev_priv(netdev);

	data[0] = adapter->tx_packets;
	data[1] = adapter->tx_bytes;
	data[2] = adapter->rx_packets;
	data[3] = adapter->rx_bytes;
	data[4] = adapter->tx_drops;
	data[5] = adapter->rx_drops;
}

static const struct ethtool_ops cnuas_ethtool_ops = {
	.get_drvinfo = cnuas_get_drvinfo,
	.get_link = cnuas_get_link,
	.get_link_ksettings = cnuas_get_link_ksettings,
	.get_strings = cnuas_get_strings,
	.get_sset_count = cnuas_get_sset_count,
	.get_ethtool_stats = cnuas_get_ethtool_stats,
};

static void cnuas_read_mac(struct cnuas_adapter *adapter, u8 *mac)
{
	u32 lo = cnuas_read(adapter, REG_MAC_LO);
	u32 hi = cnuas_read(adapter, REG_MAC_HI);

	mac[0] = lo & 0xFF;
	mac[1] = (lo >> 8) & 0xFF;
	mac[2] = (lo >> 16) & 0xFF;
	mac[3] = (lo >> 24) & 0xFF;
	mac[4] = hi & 0xFF;
	mac[5] = (hi >> 8) & 0xFF;
}

static int cnuas_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct net_device *netdev;
	struct cnuas_adapter *adapter;
	u8 mac[6];
	int err;

	err = pci_enable_device(pdev);
	if (err)
		return err;

	err = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (err) {
		err = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(32));
		if (err)
			goto err_disable;
	}

	err = pci_request_regions(pdev, CNUAS_DRV_NAME);
	if (err)
		goto err_disable;

	pci_set_master(pdev);

	netdev = alloc_etherdev(sizeof(struct cnuas_adapter));
	if (!netdev) {
		err = -ENOMEM;
		goto err_regions;
	}

	SET_NETDEV_DEV(netdev, &pdev->dev);
	adapter = netdev_priv(netdev);
	adapter->pdev = pdev;
	adapter->netdev = netdev;

	adapter->mmio = pci_iomap(pdev, 0, CNUAS_MMIO_SIZE);
	if (!adapter->mmio) {
		err = -EIO;
		goto err_free_netdev;
	}

	adapter->tx_buf = dma_alloc_coherent(&pdev->dev, CNUAS_MAX_FRAME,
					     &adapter->tx_dma, GFP_KERNEL);
	if (!adapter->tx_buf) {
		err = -ENOMEM;
		goto err_unmap;
	}

	adapter->rx_buf = dma_alloc_coherent(&pdev->dev, CNUAS_MAX_FRAME,
					     &adapter->rx_dma, GFP_KERNEL);
	if (!adapter->rx_buf) {
		err = -ENOMEM;
		goto err_free_tx;
	}

	err = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_MSI | PCI_IRQ_INTX);
	if (err < 0)
		goto err_free_rx;

	adapter->irq = pci_irq_vector(pdev, 0);

	err = request_irq(adapter->irq, cnuas_irq_handler, 0,
			  CNUAS_DRV_NAME, adapter);
	if (err)
		goto err_free_irq_vectors;

	cnuas_read_mac(adapter, mac);
	eth_hw_addr_set(netdev, mac);

	netdev->netdev_ops = &cnuas_netdev_ops;
	netdev->ethtool_ops = &cnuas_ethtool_ops;
	netdev->mtu = CNUAS_MAX_FRAME - 14;
	netdev->min_mtu = 68;
	netdev->max_mtu = CNUAS_MAX_FRAME - 14;

	netif_napi_add(netdev, &adapter->napi, cnuas_poll);

	pci_set_drvdata(pdev, netdev);

	err = register_netdev(netdev);
	if (err)
		goto err_napi_del;

	netif_carrier_off(netdev);

	WRITE_ONCE(cnuas_primary_adapter, adapter);

	dev_info(&pdev->dev, "Cnuas RoCE-IB-vNIC %pM\n", netdev->dev_addr);
	return 0;

err_napi_del:
	netif_napi_del(&adapter->napi);
	free_irq(adapter->irq, adapter);
err_free_irq_vectors:
	pci_free_irq_vectors(pdev);
err_free_rx:
	dma_free_coherent(&pdev->dev, CNUAS_MAX_FRAME,
			  adapter->rx_buf, adapter->rx_dma);
err_free_tx:
	dma_free_coherent(&pdev->dev, CNUAS_MAX_FRAME,
			  adapter->tx_buf, adapter->tx_dma);
err_unmap:
	pci_iounmap(pdev, adapter->mmio);
err_free_netdev:
	free_netdev(netdev);
err_regions:
	pci_release_regions(pdev);
err_disable:
	pci_disable_device(pdev);
	return err;
}

static void cnuas_remove(struct pci_dev *pdev)
{
	struct net_device *netdev = pci_get_drvdata(pdev);
	struct cnuas_adapter *adapter = netdev_priv(netdev);

	if (READ_ONCE(cnuas_primary_adapter) == adapter)
		WRITE_ONCE(cnuas_primary_adapter, NULL);

	unregister_netdev(netdev);
	netif_napi_del(&adapter->napi);
	free_irq(adapter->irq, adapter);
	pci_free_irq_vectors(pdev);
	dma_free_coherent(&pdev->dev, CNUAS_MAX_FRAME,
			  adapter->rx_buf, adapter->rx_dma);
	dma_free_coherent(&pdev->dev, CNUAS_MAX_FRAME,
			  adapter->tx_buf, adapter->tx_dma);
	pci_iounmap(pdev, adapter->mmio);
	free_netdev(netdev);
	pci_release_regions(pdev);
	pci_disable_device(pdev);
}

static struct pci_driver cnuas_pci_driver = {
	.name = CNUAS_DRV_NAME,
	.id_table = cnuas_pci_ids,
	.probe = cnuas_probe,
	.remove = cnuas_remove,
};

module_pci_driver(cnuas_pci_driver);
