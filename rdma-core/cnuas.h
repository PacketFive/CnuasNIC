/* SPDX-License-Identifier: GPL-2.0 or BSD-3-Clause */

#ifndef CNUAS_H
#define CNUAS_H

#include <infiniband/driver.h>
#include <infiniband/verbs.h>
#include <util/util.h>

#define CNUAS_ABI_VERSION 1

struct cnuas_device {
	struct verbs_device ibv_dev;
};

struct cnuas_context {
	struct verbs_context vctx;
};

#endif
