#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later OR MIT
"""
Functional test for cnuasnic-vfu.

Starts the server, attaches it to QEMU through vfio-user-pci under the qtest
accelerator, and drives the device from the qtest protocol. A SEQPACKET
listener stands in for the Cnuas switch.

Usage: test-cnuasnic-vfu.py SERVER QEMU
"""

import os
import socket
import subprocess
import sys
import tempfile
import time

VENDOR, DEVICE = 0x1b36, 0x0017
SLOT = 4
BAR0 = 0xfe000000
MAC = "02:00:00:aa:bb:01"

TX_ADDR_LO, TX_ADDR_HI, TX_LEN, TX_DOORBELL = 0x00, 0x04, 0x08, 0x0c
RX_ADDR_LO, RX_ADDR_HI, RX_LEN, RX_STATUS = 0x10, 0x14, 0x18, 0x1c
IRQ_STATUS, IRQ_MASK, LINK_STATUS = 0x20, 0x24, 0x28
MAC_LO, MAC_HI = 0x2c, 0x30
IRQ_RX, IRQ_TX = 1, 2

TX_BUF = 0x100000
RX_BUF = 0x200000


class QTest:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(1)
        self.buf = b""

    def accept(self):
        self.sock.settimeout(30)
        self.conn, _ = self.sock.accept()
        self.conn.settimeout(30)

    def cmd(self, line):
        self.conn.sendall(line.encode() + b"\n")
        while True:
            while b"\n" not in self.buf:
                self.buf += self.conn.recv(4096)
            resp, self.buf = self.buf.split(b"\n", 1)
            resp = resp.decode()
            if resp.startswith("IRQ"):
                continue
            if not resp.startswith("OK"):
                raise RuntimeError(f"qtest '{line}': {resp}")
            return resp[3:]

    def cfg_addr(self, reg):
        return 0x80000000 | SLOT << 11 | (reg & 0xfc)

    def cfg_read(self, reg, size=4):
        self.cmd(f"outl 0xcf8 {self.cfg_addr(reg):#x}")
        off = 0xcfc + (reg & 3)
        op = {1: "inb", 2: "inw", 4: "inl"}[size]
        return int(self.cmd(f"{op} {off:#x}"), 16)

    def cfg_write(self, reg, val, size=4):
        self.cmd(f"outl 0xcf8 {self.cfg_addr(reg):#x}")
        off = 0xcfc + (reg & 3)
        op = {1: "outb", 2: "outw", 4: "outl"}[size]
        self.cmd(f"{op} {off:#x} {val:#x}")

    def readl(self, off):
        return int(self.cmd(f"readl {BAR0 + off:#x}"), 16)

    def writel(self, off, val):
        self.cmd(f"writel {BAR0 + off:#x} {val:#x}")

    def memwrite(self, addr, data):
        self.cmd(f"write {addr:#x} {len(data):#x} 0x{data.hex()}")

    def memread(self, addr, size):
        return bytes.fromhex(self.cmd(f"read {addr:#x} {size:#x}")[2:])


def check(cond, what):
    if not cond:
        raise AssertionError(what)
    print(f"ok - {what}")


def wait_for(fn, what, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            print(f"ok - {what}")
            return
        time.sleep(0.05)
    raise AssertionError(what)


def find_cap(qt, cap_id):
    pos = qt.cfg_read(0x34, 1)
    while pos:
        if qt.cfg_read(pos, 1) == cap_id:
            return pos
        pos = qt.cfg_read(pos + 1, 1)
    return 0


def main():
    server_bin, qemu_bin = sys.argv[1], sys.argv[2]
    tmp = tempfile.mkdtemp(prefix="cnuasnic-vfu-")
    vfu_path = os.path.join(tmp, "vfu.sock")
    sw_path = os.path.join(tmp, "switch.sock")
    qt_path = os.path.join(tmp, "qtest.sock")
    procs = []

    sw = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sw.bind(sw_path)
    sw.listen(1)
    sw.settimeout(10)

    try:
        server = subprocess.Popen([server_bin, "-s", sw_path,
                                   "-m", MAC, vfu_path])
        procs.append(server)
        port, _ = sw.accept()
        port.settimeout(5)
        check(True, "server connected to the switch")
        wait_for(lambda: os.path.exists(vfu_path), "vfio-user socket created")

        qt = QTest(qt_path)
        qemu = subprocess.Popen([
            qemu_bin, "-machine", "pc,accel=qtest,memory-backend=mem",
            "-object", "memory-backend-memfd,id=mem,size=64M,share=on",
            "-m", "64M", "-display", "none", "-nodefaults",
            "-qtest", f"unix:{qt_path}", "-qtest-log", "/dev/null",
            "-device", '{"driver":"vfio-user-pci","addr":"%d",'
                       '"socket":{"path":"%s","type":"unix"}}'
                       % (SLOT, vfu_path)])
        procs.append(qemu)
        qt.accept()

        check(qt.cfg_read(0x00) == DEVICE << 16 | VENDOR,
              "vendor/device ID 1b36:0017")
        check(qt.cfg_read(0x2c) == 0x1100 << 16 | 0x1af4,
              "subsystem ID 1af4:1100")
        check(qt.cfg_read(0x08) == 0x02800001, "class 0x0280, revision 1")
        check(qt.cfg_read(0x3d, 1) == 1, "interrupt pin A")
        check(find_cap(qt, 0x05) != 0, "MSI capability present")
        px = find_cap(qt, 0x10)
        check(px != 0, "PCIe capability present")
        check(qt.cfg_read(px + 0x12, 2) & 0x3ff == 5 | 16 << 4,
              "PCIe link status Gen5 x16")

        qt.cfg_write(0x10, 0xffffffff)
        check(qt.cfg_read(0x10) & ~0xf == 0xfffff000, "BAR0 is 4 KiB")
        qt.cfg_write(0x10, BAR0)
        qt.cfg_write(0x04, 0x0006, 2)

        check(qt.readl(LINK_STATUS) == 1, "link up")
        check(qt.readl(MAC_LO) == 0xaa000002 and qt.readl(MAC_HI) == 0x01bb,
              "MAC registers match --mac")
        qt.writel(IRQ_STATUS, 0xffffffff)
        check(qt.readl(IRQ_STATUS) == 0, "IRQ status write-1-to-clear")

        frame = bytes(range(256)) * 4
        qt.memwrite(TX_BUF, frame)
        qt.writel(TX_ADDR_LO, TX_BUF)
        qt.writel(TX_ADDR_HI, 0)
        qt.writel(TX_LEN, len(frame))
        qt.writel(TX_DOORBELL, 1)
        check(port.recv(65536) == frame, "TX frame reached the switch")
        check(qt.readl(IRQ_STATUS) & IRQ_TX, "TX complete interrupt")

        qt.writel(RX_ADDR_LO, RX_BUF)
        qt.writel(RX_ADDR_HI, 0)
        rx = bytes(reversed(frame))[:1500]
        port.send(rx)
        wait_for(lambda: qt.readl(RX_STATUS) == 1, "RX frame delivered")
        check(qt.readl(RX_LEN) == len(rx), "RX length")
        check(qt.memread(RX_BUF, len(rx)) == rx, "RX data in guest memory")
        check(qt.readl(IRQ_STATUS) & IRQ_RX, "RX complete interrupt")

        port.send(b"x" * 100)
        time.sleep(0.3)
        check(qt.readl(RX_LEN) == len(rx), "second frame waits for the slot")
        qt.writel(RX_STATUS, 0)
        wait_for(lambda: qt.readl(RX_LEN) == 100,
                 "queued frame delivered after slot release")
        qt.writel(RX_STATUS, 0)

        port.send(b"y" * 10000)
        port.send(b"z" * 64)
        wait_for(lambda: qt.readl(RX_LEN) == 64,
                 "oversized frame dropped, next one delivered")

        qt.writel(IRQ_MASK, 7)
        qt.cmd("outb 0xcf9 0x6")
        qt.cfg_write(0x10, BAR0)
        qt.cfg_write(0x04, 0x0006, 2)
        wait_for(lambda: qt.readl(IRQ_MASK) == 0 and qt.readl(RX_STATUS) == 0,
                 "registers cleared on reset")
        check(qt.readl(LINK_STATUS) == 1, "link kept across reset")
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
    print("PASS")


if __name__ == "__main__":
    main()
