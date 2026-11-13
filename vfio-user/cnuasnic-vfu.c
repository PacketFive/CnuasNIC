// SPDX-License-Identifier: GPL-2.0-or-later OR MIT
/*
 * CnuasNIC vfio-user server
 *
 * Emulates the Cnuas virtual RDMA network adapter (1b36:0017) as a
 * vfio-user device. QEMU attaches it with "-device vfio-user-pci".
 *
 * Copyright (c) 2026 PacketFive
 */

#include <alloca.h>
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
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include "libvfio-user.h"

#define CNUASNIC_VENDOR_ID		0x1b36
#define CNUASNIC_DEVICE_ID		0x0017
#define CNUASNIC_SUBVENDOR_ID		0x1af4
#define CNUASNIC_SUBSYSTEM_ID		0x1100
#define CNUASNIC_REVISION		1

#define CNUASNIC_BAR0_SIZE		4096
#define CNUASNIC_MAX_FRAME		9216
#define CNUASNIC_SOCK_BUF		(8 * 1024 * 1024)
#define CNUASNIC_POLL_MS		1000	/* also the switch reconnect interval */
#define CNUASNIC_DMA_SEGS		4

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

#define LINK_UP				(1u << 0)
#define RX_READY			(1u << 0)

/* PCIe link: 32 GT/s (Gen5), x16 */
#define CNUASNIC_LINK_SPEED		5
#define CNUASNIC_LINK_SPEEDS		0x3e
#define CNUASNIC_LINK_WIDTH		16

struct cnuasnic {
	vfu_ctx_t *vfu;
	const char *switch_path;
	int sock;
	uint8_t mac[6];

	uint32_t tx_addr_lo;
	uint32_t tx_addr_hi;
	uint32_t tx_len;
	uint32_t rx_addr_lo;
	uint32_t rx_addr_hi;
	uint32_t rx_len;
	uint32_t rx_status;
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

static void nic_set_link(struct cnuasnic *n, bool up)
{
	uint32_t status = up ? LINK_UP : 0;

	if (n->link_status == status)
		return;
	n->link_status = status;
	n->irq_status |= IRQ_LINK_CHANGE;
	nic_update_irq(n);
}

/*
 * Copy to or from guest memory through the client's shared mappings. The
 * message-based vfu_sgl_read()/vfu_sgl_write() path is not used: it can race
 * with client requests on the single vfio-user socket.
 */
static int nic_dma(struct cnuasnic *n, uint64_t addr, void *buf, size_t len,
		   bool write)
{
	dma_sg_t *sg = alloca(dma_sg_size() * CNUASNIC_DMA_SEGS);
	struct iovec iov[CNUASNIC_DMA_SEGS];
	uint8_t *p = buf;
	int cnt, i;

	cnt = vfu_addr_to_sgl(n->vfu, (vfu_dma_addr_t)(uintptr_t)addr, len,
			      sg, CNUASNIC_DMA_SEGS,
			      write ? PROT_READ | PROT_WRITE : PROT_READ);
	if (cnt < 0)
		return -1;
	if (vfu_sgl_get(n->vfu, sg, iov, cnt, 0) < 0)
		return -1;
	for (i = 0; i < cnt; i++) {
		if (write)
			memcpy(iov[i].iov_base, p, iov[i].iov_len);
		else
			memcpy(p, iov[i].iov_base, iov[i].iov_len);
		p += iov[i].iov_len;
	}
	vfu_sgl_put(n->vfu, sg, iov, cnt);
	return 0;
}

static void nic_disconnect(struct cnuasnic *n)
{
	if (n->sock >= 0) {
		close(n->sock);
		n->sock = -1;
	}
	nic_set_link(n, false);
}

static void nic_connect(struct cnuasnic *n)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int size = CNUASNIC_SOCK_BUF;
	int fd;

	if (!n->switch_path || n->sock >= 0)
		return;
	if (strlen(n->switch_path) >= sizeof(addr.sun_path)) {
		vfu_log(n->vfu, LOG_ERR, "switch socket path is too long");
		n->switch_path = NULL;
		return;
	}

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		vfu_log(n->vfu, LOG_ERR, "socket: %m");
		return;
	}
	strcpy(addr.sun_path, n->switch_path);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return;
	}
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));

	n->sock = fd;
	vfu_log(n->vfu, LOG_INFO, "connected to switch %s", n->switch_path);
	nic_set_link(n, true);
}

static void nic_transmit(struct cnuasnic *n)
{
	uint8_t frame[CNUASNIC_MAX_FRAME];
	uint64_t addr;
	ssize_t sent;

	if (!n->tx_len || n->tx_len > sizeof(frame)) {
		vfu_log(n->vfu, LOG_ERR, "invalid TX length %u", n->tx_len);
		return;
	}

	addr = (uint64_t)n->tx_addr_hi << 32 | n->tx_addr_lo;
	if (nic_dma(n, addr, frame, n->tx_len, false) < 0) {
		vfu_log(n->vfu, LOG_ERR, "TX DMA read failed at 0x%llx: %m",
			(unsigned long long)addr);
		return;
	}

	if (n->sock >= 0 && n->link_status == LINK_UP) {
		sent = send(n->sock, frame, n->tx_len, MSG_NOSIGNAL);
		if (sent < 0) {
			vfu_log(n->vfu, LOG_ERR, "TX failed: %m");
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				nic_disconnect(n);
		}
	}

	n->irq_status |= IRQ_TX_COMPLETE;
	nic_update_irq(n);
}

static void nic_receive(struct cnuasnic *n)
{
	uint8_t frame[CNUASNIC_MAX_FRAME];
	uint64_t addr;
	ssize_t len;

	if (n->sock < 0 || n->rx_status == RX_READY)
		return;

	/* MSG_TRUNC returns the real length so oversized frames are seen */
	len = recv(n->sock, frame, sizeof(frame), MSG_DONTWAIT | MSG_TRUNC);
	if (len == 0) {
		vfu_log(n->vfu, LOG_INFO, "switch closed the connection");
		nic_disconnect(n);
		return;
	}
	if (len < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			vfu_log(n->vfu, LOG_ERR, "RX failed: %m");
			nic_disconnect(n);
		}
		return;
	}
	if ((size_t)len > sizeof(frame)) {
		vfu_log(n->vfu, LOG_ERR, "dropped %zd-byte frame, maximum is %d",
			len, CNUASNIC_MAX_FRAME);
		return;
	}

	addr = (uint64_t)n->rx_addr_hi << 32 | n->rx_addr_lo;
	if (!addr) {
		vfu_log(n->vfu, LOG_ERR, "dropped frame without a guest buffer");
		return;
	}
	if (nic_dma(n, addr, frame, len, true) < 0) {
		vfu_log(n->vfu, LOG_ERR, "RX DMA write failed at 0x%llx: %m",
			(unsigned long long)addr);
		return;
	}

	n->rx_len = len;
	n->rx_status = RX_READY;
	n->irq_status |= IRQ_RX_COMPLETE;
	nic_update_irq(n);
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
	case REG_RX_LEN:
		return n->rx_len;
	case REG_RX_STATUS:
		return n->rx_status;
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
	case REG_TX_DOORBELL:
		nic_transmit(n);
		break;
	case REG_RX_ADDR_LO:
		n->rx_addr_lo = value;
		break;
	case REG_RX_ADDR_HI:
		n->rx_addr_hi = value;
		break;
	case REG_RX_STATUS:
		if (!value && n->rx_status == RX_READY) {
			n->rx_status = 0;
			n->rx_len = 0;
		}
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
	n->rx_len = 0;
	n->rx_status = 0;
	n->irq_status = 0;
	n->irq_mask = 0;
}

static int reset_cb(vfu_ctx_t *vfu, vfu_reset_type_t type)
{
	vfu_log(vfu, LOG_INFO, "reset (type %d)", type);
	nic_reset_regs(vfu_get_private(vfu));
	return 0;
}

/*
 * All DMA is issued from the main loop between vfu_run_ctx() calls, never
 * concurrently with it, so the device is always quiescent when asked.
 */
static int quiesce_cb(vfu_ctx_t *vfu)
{
	(void)vfu;
	return 0;
}

static void dma_register_cb(vfu_ctx_t *vfu, vfu_dma_info_t *info)
{
	(void)vfu;
	(void)info;
}

static void dma_unregister_cb(vfu_ctx_t *vfu, vfu_dma_info_t *info)
{
	(void)vfu;
	(void)info;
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

	if (vfu_setup_device_dma(n->vfu, LIBVFIO_USER_MAX_DMA_REGIONS,
				 dma_register_cb, dma_unregister_cb) < 0)
		err(EXIT_FAILURE, "set up DMA");
	if (vfu_setup_device_reset_cb(n->vfu, reset_cb) < 0)
		err(EXIT_FAILURE, "set up reset callback");
	vfu_setup_device_quiesce_cb(n->vfu, quiesce_cb);
}

static void usage(FILE *f, const char *prog)
{
	fprintf(f,
		"Usage: %s [options] SOCKET\n"
		"\n"
		"Serve a CnuasNIC device on the vfio-user socket SOCKET.\n"
		"\n"
		"  -s, --switch PATH   connect to the Cnuas switch port socket PATH\n"
		"  -m, --mac ADDR      MAC address (default: random, locally administered)\n"
		"  -v, --verbose       log debug messages\n"
		"  -h, --help          show this help\n",
		prog);
}

int main(int argc, char *argv[])
{
	static const struct option opts[] = {
		{ "switch", required_argument, NULL, 's' },
		{ "mac", required_argument, NULL, 'm' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct cnuasnic n = { .sock = -1 };
	struct sigaction sa = { .sa_handler = on_signal };
	bool have_mac = false, attached = false;
	int level = LOG_INFO;
	int opt;

	while ((opt = getopt_long(argc, argv, "s:m:vh", opts, NULL)) != -1) {
		switch (opt) {
		case 's':
			n.switch_path = optarg;
			break;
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
	signal(SIGPIPE, SIG_IGN);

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
	nic_connect(&n);

	while (!stop) {
		struct pollfd pfd[2];
		int nfds = 1;

		if (!attached) {
			if (vfu_attach_ctx(n.vfu) == 0) {
				attached = true;
				vfu_log(n.vfu, LOG_INFO, "client attached");
			} else if (errno != EAGAIN && errno != EWOULDBLOCK) {
				err(EXIT_FAILURE, "vfu_attach_ctx");
			}
		}

		pfd[0].fd = vfu_get_poll_fd(n.vfu);
		pfd[0].events = POLLIN;
		/* One receive slot: leave frames queued until it is free */
		if (attached && n.sock >= 0 && n.rx_status != RX_READY) {
			pfd[1].fd = n.sock;
			pfd[1].events = POLLIN;
			nfds = 2;
		}

		if (poll(pfd, nfds, CNUASNIC_POLL_MS) < 0) {
			if (errno == EINTR)
				continue;
			err(EXIT_FAILURE, "poll");
		}

		if (attached && pfd[0].revents) {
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
		if (nfds == 2 && pfd[1].revents)
			nic_receive(&n);
		nic_connect(&n);
	}

	vfu_destroy_ctx(n.vfu);
	if (n.sock >= 0)
		close(n.sock);
	return EXIT_SUCCESS;
}
