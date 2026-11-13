// SPDX-License-Identifier: GPL-2.0-or-later OR MIT
/*
 * CnuasNIC vfio-user server
 *
 * Emulates the Cnuas virtual RDMA network adapter (1b36:0017) as a
 * vfio-user device. QEMU attaches it with "-device vfio-user-pci".
 *
 * Copyright (c) 2026 PacketFive
 */

#include <err.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <syslog.h>
#include <unistd.h>

#include "libvfio-user.h"

#define CNUASNIC_VENDOR_ID		0x1b36
#define CNUASNIC_DEVICE_ID		0x0017
#define CNUASNIC_SUBVENDOR_ID		0x1af4
#define CNUASNIC_SUBSYSTEM_ID		0x1100
#define CNUASNIC_REVISION		1

#define CNUASNIC_BAR0_SIZE		4096
#define CNUASNIC_POLL_MS		1000

#define REG_TX_ADDR_LO			0x00
#define REG_TX_ADDR_HI			0x04
#define REG_TX_LEN			0x08
#define REG_TX_DOORBELL			0x0c
#define REG_RX_ADDR_LO			0x10
#define REG_RX_ADDR_HI			0x14
#define REG_RX_LEN			0x18
#define REG_RX_STATUS			0x1c
#define REG_IRQ_STATUS			0x20
#define REG_IRQ_MASK			0x24
#define REG_LINK_STATUS			0x28
#define REG_MAC_LO			0x2c
#define REG_MAC_HI			0x30

#define IRQ_RX_COMPLETE			(1u << 0)
#define IRQ_TX_COMPLETE			(1u << 1)
#define IRQ_LINK_CHANGE			(1u << 2)

/* PCIe link: 32 GT/s (Gen5), x16 */
#define CNUASNIC_LINK_SPEED		5
#define CNUASNIC_LINK_SPEEDS		0x3e
#define CNUASNIC_LINK_WIDTH		16

struct cnuasnic {
	vfu_ctx_t *vfu;
	uint8_t mac[6];

	uint32_t tx_addr_lo;
	uint32_t tx_addr_hi;
	uint32_t tx_len;
	uint32_t rx_addr_lo;
	uint32_t rx_addr_hi;
	uint32_t irq_status;
	uint32_t irq_mask;
	uint32_t link_status;
};

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void log_cb(vfu_ctx_t *vfu, int level, const char *msg)
{
	(void)vfu;
	fprintf(stderr, "cnuasnic-vfu: %s%s\n",
		level <= LOG_ERR ? "error: " : "", msg);
}

static void nic_update_irq(struct cnuasnic *n)
{
	if (!(n->irq_status & n->irq_mask))
		return;
	/* ENOENT: the guest has not enabled INTx or MSI yet */
	if (vfu_irq_trigger(n->vfu, 0) < 0 && errno != ENOENT)
		vfu_log(n->vfu, LOG_ERR, "IRQ trigger failed: %m");
}

/*
 * vfio INTx is masked after each trigger and unmasked on guest EOI. Raise it
 * again on unmask while a source is still pending, as a level line would.
 */
static void irq_state_cb(vfu_ctx_t *vfu, uint32_t start, uint32_t count,
			 bool mask)
{
	(void)start;
	(void)count;
	if (!mask)
		nic_update_irq(vfu_get_private(vfu));
}

static uint32_t bar0_read(struct cnuasnic *n, loff_t offset)
{
	switch (offset) {
	case REG_TX_ADDR_LO:
		return n->tx_addr_lo;
	case REG_TX_ADDR_HI:
		return n->tx_addr_hi;
	case REG_TX_LEN:
		return n->tx_len;
	case REG_RX_ADDR_LO:
		return n->rx_addr_lo;
	case REG_RX_ADDR_HI:
		return n->rx_addr_hi;
	case REG_IRQ_STATUS:
		return n->irq_status;
	case REG_IRQ_MASK:
		return n->irq_mask;
	case REG_LINK_STATUS:
		return n->link_status;
	case REG_MAC_LO:
		return n->mac[0] | n->mac[1] << 8 | n->mac[2] << 16 |
		       (uint32_t)n->mac[3] << 24;
	case REG_MAC_HI:
		return n->mac[4] | n->mac[5] << 8;
	default:
		vfu_log(n->vfu, LOG_DEBUG, "read from unknown register 0x%llx",
			(unsigned long long)offset);
		return 0;
	}
}

static void bar0_write(struct cnuasnic *n, loff_t offset, uint32_t value)
{
	switch (offset) {
	case REG_TX_ADDR_LO:
		n->tx_addr_lo = value;
		break;
	case REG_TX_ADDR_HI:
		n->tx_addr_hi = value;
		break;
	case REG_TX_LEN:
		n->tx_len = value;
		break;
	case REG_RX_ADDR_LO:
		n->rx_addr_lo = value;
		break;
	case REG_RX_ADDR_HI:
		n->rx_addr_hi = value;
		break;
	case REG_IRQ_STATUS:
		n->irq_status &= ~value;
		break;
	case REG_IRQ_MASK:
		n->irq_mask = value;
		nic_update_irq(n);
		break;
	default:
		vfu_log(n->vfu, LOG_DEBUG, "write to unknown register 0x%llx",
			(unsigned long long)offset);
		break;
	}
}

static ssize_t bar0_access(vfu_ctx_t *vfu, char *buf, size_t count,
			   loff_t offset, bool is_write)
{
	struct cnuasnic *n = vfu_get_private(vfu);
	uint32_t value;

	if (count != sizeof(value) || offset % sizeof(value)) {
		vfu_log(vfu, LOG_ERR, "unsupported %zu-byte access at 0x%llx",
			count, (unsigned long long)offset);
		errno = EINVAL;
		return -1;
	}

	if (is_write) {
		memcpy(&value, buf, sizeof(value));
		bar0_write(n, offset, value);
	} else {
		value = bar0_read(n, offset);
		memcpy(buf, &value, sizeof(value));
	}
	return count;
}

static void nic_reset_regs(struct cnuasnic *n)
{
	n->tx_addr_lo = 0;
	n->tx_addr_hi = 0;
	n->tx_len = 0;
	n->rx_addr_lo = 0;
	n->rx_addr_hi = 0;
	n->irq_status = 0;
	n->irq_mask = 0;
}

static int reset_cb(vfu_ctx_t *vfu, vfu_reset_type_t type)
{
	vfu_log(vfu, LOG_INFO, "reset (type %d)", type);
	nic_reset_regs(vfu_get_private(vfu));
	return 0;
}

static int parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];
	char end;
	int i;

	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2],
		   &b[3], &b[4], &b[5], &end) != 6)
		return -1;
	for (i = 0; i < 6; i++)
		mac[i] = b[i];
	/* Reject multicast and all-zero addresses */
	if (mac[0] & 1 || !(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]))
		return -1;
	return 0;
}

/* Random locally administered unicast address, unique per instance */
static void random_mac(uint8_t mac[6])
{
	if (getrandom(mac, 6, 0) != 6)
		err(EXIT_FAILURE, "getrandom");
	mac[0] = (mac[0] & 0xfc) | 0x02;
}

static void setup_pci(struct cnuasnic *n)
{
	vfu_pci_config_space_t *cfg;
	struct msicap msi = {
		.hdr.id = PCI_CAP_ID_MSI,
		.mc.c64 = 1,
	};
	struct pxcap px = {
		.hdr.id = PCI_CAP_ID_EXP,
		.pxcaps.ver = 2,
	};
	uint32_t lnkcap = CNUASNIC_LINK_SPEED | CNUASNIC_LINK_WIDTH << 4;
	uint16_t lnksta = CNUASNIC_LINK_SPEED | CNUASNIC_LINK_WIDTH << 4;
	uint32_t lnkcap2 = CNUASNIC_LINK_SPEEDS;
	uint8_t *raw;
	ssize_t pos;

	if (vfu_pci_init(n->vfu, VFU_PCI_TYPE_EXPRESS, PCI_HEADER_TYPE_NORMAL,
			 0) < 0)
		err(EXIT_FAILURE, "vfu_pci_init");
	vfu_pci_set_id(n->vfu, CNUASNIC_VENDOR_ID, CNUASNIC_DEVICE_ID,
		       CNUASNIC_SUBVENDOR_ID, CNUASNIC_SUBSYSTEM_ID);
	/* Network controller, other */
	vfu_pci_set_class(n->vfu, 0x02, 0x80, 0x00);

	cfg = vfu_pci_get_config_space(n->vfu);
	cfg->hdr.rid = CNUASNIC_REVISION;
	cfg->hdr.intr.ipin = 1;

	if (vfu_pci_add_capability(n->vfu, 0, 0, &msi) < 0)
		err(EXIT_FAILURE, "add MSI capability");
	pos = vfu_pci_add_capability(n->vfu, 0, 0, &px);
	if (pos < 0)
		err(EXIT_FAILURE, "add PCIe capability");
	raw = (uint8_t *)cfg + pos;
	memcpy(raw + PCI_EXP_LNKCAP, &lnkcap, sizeof(lnkcap));
	memcpy(raw + PCI_EXP_LNKSTA, &lnksta, sizeof(lnksta));
	memcpy(raw + PCI_EXP_LNKCAP2, &lnkcap2, sizeof(lnkcap2));

	if (vfu_setup_region(n->vfu, VFU_PCI_DEV_BAR0_REGION_IDX,
			     CNUASNIC_BAR0_SIZE, bar0_access,
			     VFU_REGION_FLAG_RW | VFU_REGION_FLAG_MEM,
			     NULL, 0, -1, 0) < 0)
		err(EXIT_FAILURE, "set up BAR0");

	if (vfu_setup_device_nr_irqs(n->vfu, VFU_DEV_INTX_IRQ, 1) < 0 ||
	    vfu_setup_device_nr_irqs(n->vfu, VFU_DEV_MSI_IRQ, 1) < 0)
		err(EXIT_FAILURE, "set up IRQs");
	if (vfu_setup_irq_state_callback(n->vfu, VFU_DEV_INTX_IRQ,
					 irq_state_cb) < 0)
		err(EXIT_FAILURE, "set up INTx state callback");

	if (vfu_setup_device_reset_cb(n->vfu, reset_cb) < 0)
		err(EXIT_FAILURE, "set up reset callback");
}

static void usage(FILE *f, const char *prog)
{
	fprintf(f,
		"Usage: %s [options] SOCKET\n"
		"\n"
		"Serve a CnuasNIC device on the vfio-user socket SOCKET.\n"
		"\n"
		"  -m, --mac ADDR      MAC address (default: random, locally administered)\n"
		"  -v, --verbose       log debug messages\n"
		"  -h, --help          show this help\n",
		prog);
}

int main(int argc, char *argv[])
{
	static const struct option opts[] = {
		{ "mac", required_argument, NULL, 'm' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct cnuasnic n = { 0 };
	struct sigaction sa = { .sa_handler = on_signal };
	bool have_mac = false, attached = false;
	int level = LOG_INFO;
	int opt;

	while ((opt = getopt_long(argc, argv, "m:vh", opts, NULL)) != -1) {
		switch (opt) {
		case 'm':
			if (parse_mac(optarg, n.mac) < 0)
				errx(EXIT_FAILURE, "invalid MAC address '%s'",
				     optarg);
			have_mac = true;
			break;
		case 'v':
			level = LOG_DEBUG;
			break;
		case 'h':
			usage(stdout, argv[0]);
			return EXIT_SUCCESS;
		default:
			usage(stderr, argv[0]);
			return EXIT_FAILURE;
		}
	}
	if (optind != argc - 1) {
		usage(stderr, argv[0]);
		return EXIT_FAILURE;
	}
	if (!have_mac)
		random_mac(n.mac);

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	n.vfu = vfu_create_ctx(VFU_TRANS_SOCK, argv[optind],
			       LIBVFIO_USER_FLAG_ATTACH_NB, &n,
			       VFU_DEV_TYPE_PCI);
	if (!n.vfu)
		err(EXIT_FAILURE, "vfu_create_ctx %s", argv[optind]);
	vfu_setup_log(n.vfu, log_cb, level);
	setup_pci(&n);
	if (vfu_realize_ctx(n.vfu) < 0)
		err(EXIT_FAILURE, "vfu_realize_ctx");

	vfu_log(n.vfu, LOG_INFO,
		"listening on %s, MAC %02x:%02x:%02x:%02x:%02x:%02x",
		argv[optind], n.mac[0], n.mac[1], n.mac[2], n.mac[3],
		n.mac[4], n.mac[5]);

	while (!stop) {
		struct pollfd pfd;

		if (!attached) {
			if (vfu_attach_ctx(n.vfu) == 0) {
				attached = true;
				vfu_log(n.vfu, LOG_INFO, "client attached");
			} else if (errno != EAGAIN && errno != EWOULDBLOCK) {
				err(EXIT_FAILURE, "vfu_attach_ctx");
			}
		}

		pfd.fd = vfu_get_poll_fd(n.vfu);
		pfd.events = POLLIN;

		if (poll(&pfd, 1, CNUASNIC_POLL_MS) < 0) {
			if (errno == EINTR)
				continue;
			err(EXIT_FAILURE, "poll");
		}

		if (attached && pfd.revents) {
			if (vfu_run_ctx(n.vfu) < 0) {
				if (errno == ENOTCONN) {
					vfu_log(n.vfu, LOG_INFO,
						"client disconnected");
					attached = false;
				} else if (errno != EAGAIN && errno != EINTR) {
					err(EXIT_FAILURE, "vfu_run_ctx");
				}
			}
		}
	}

	vfu_destroy_ctx(n.vfu);
	return EXIT_SUCCESS;
}
