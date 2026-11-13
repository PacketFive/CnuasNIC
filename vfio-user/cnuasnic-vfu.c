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
#include <syslog.h>
#include <unistd.h>

#include "libvfio-user.h"

#define CNUASNIC_VENDOR_ID		0x1b36
#define CNUASNIC_DEVICE_ID		0x0017
#define CNUASNIC_SUBVENDOR_ID		0x1af4
#define CNUASNIC_SUBSYSTEM_ID		0x1100
#define CNUASNIC_REVISION		1

#define CNUASNIC_POLL_MS		1000

/* PCIe link: 32 GT/s (Gen5), x16 */
#define CNUASNIC_LINK_SPEED		5
#define CNUASNIC_LINK_SPEEDS		0x3e
#define CNUASNIC_LINK_WIDTH		16

struct cnuasnic {
	vfu_ctx_t *vfu;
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

static void setup_pci(struct cnuasnic *n)
{
	vfu_pci_config_space_t *cfg;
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

	pos = vfu_pci_add_capability(n->vfu, 0, 0, &px);
	if (pos < 0)
		err(EXIT_FAILURE, "add PCIe capability");
	raw = (uint8_t *)cfg + pos;
	memcpy(raw + PCI_EXP_LNKCAP, &lnkcap, sizeof(lnkcap));
	memcpy(raw + PCI_EXP_LNKSTA, &lnksta, sizeof(lnksta));
	memcpy(raw + PCI_EXP_LNKCAP2, &lnkcap2, sizeof(lnkcap2));
}

static void usage(FILE *f, const char *prog)
{
	fprintf(f,
		"Usage: %s [options] SOCKET\n"
		"\n"
		"Serve a CnuasNIC device on the vfio-user socket SOCKET.\n"
		"\n"
		"  -v, --verbose       log debug messages\n"
		"  -h, --help          show this help\n",
		prog);
}

int main(int argc, char *argv[])
{
	static const struct option opts[] = {
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	struct cnuasnic n = { 0 };
	struct sigaction sa = { .sa_handler = on_signal };
	bool attached = false;
	int level = LOG_INFO;
	int opt;

	while ((opt = getopt_long(argc, argv, "vh", opts, NULL)) != -1) {
		switch (opt) {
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

	vfu_log(n.vfu, LOG_INFO, "listening on %s", argv[optind]);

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
