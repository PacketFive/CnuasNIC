# SPDX-License-Identifier: GPL-2.0-or-later OR MIT
#
# CnuasNIC vfio-user server
#
#   make            build against libvfio-user from ../third_party
#   make check      run the functional test (needs QEMU 10.1 or later)
#
# To use an installed libvfio-user instead of the submodule:
#   make LIBVFIO_USER_CFLAGS=-I/usr/local/include/vfio-user \
#        LIBVFIO_USER_LIBS="-L/usr/local/lib64 -lvfio-user"

CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra
MESON ?= meson
NINJA ?= ninja
PYTHON ?= python3
QEMU ?= qemu-system-x86_64

SUBMODULE := ../third_party/libvfio-user
VFU_BUILD := build/libvfio-user
VFU_LIB := $(VFU_BUILD)/lib/libvfio-user.a

ifeq ($(origin LIBVFIO_USER_LIBS),undefined)
LIBVFIO_USER_CFLAGS := -I$(SUBMODULE)/include
LIBVFIO_USER_LIBS := $(VFU_LIB) $(shell pkg-config --libs json-c)
VFU_DEP := $(VFU_LIB)
endif

all: cnuasnic-vfu

cnuasnic-vfu: cnuasnic-vfu.c $(VFU_DEP)
	$(CC) $(CFLAGS) $(LIBVFIO_USER_CFLAGS) -o $@ $< $(LDFLAGS) \
		$(LIBVFIO_USER_LIBS)

$(VFU_LIB):
	@test -f $(SUBMODULE)/meson.build || { \
		echo "libvfio-user missing: git submodule update --init" >&2; \
		exit 1; }
	$(MESON) setup --default-library=static --buildtype=release \
		$(VFU_BUILD) $(SUBMODULE)
	$(NINJA) -C $(VFU_BUILD) lib/libvfio-user.a

check: cnuasnic-vfu
	$(PYTHON) tests/test-cnuasnic-vfu.py ./cnuasnic-vfu $(QEMU)

clean:
	rm -rf build cnuasnic-vfu

.PHONY: all check clean
