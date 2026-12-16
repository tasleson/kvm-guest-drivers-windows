#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# Measure the run-time cost of vioscsi's I/O telemetry, and check that the
# counters it reports add up to the I/O the guest actually issued.
#
# The harness boots the existing golden Windows image (the one
# qemu/scripts/setup-windows-inject-vm.sh installs) through a throwaway
# qcow2 overlay, so the golden image is never modified. It uses the *installed*
# QEMU (/usr/bin/qemu-system-x86_64), not the local inject-error build: the
# performance comparison must not depend on the error-injection block filter.
#
# One virtio-scsi controller is attached with --disks targets (default 8),
# each on its own SCSI target ID (scsi-id) so the per-target telemetry rows
# can be matched to individual disks. The guest is driven through the QEMU
# guest agent: diskspd is uploaded and run against the raw PhysicalDriveN
# devices, and GetVioScsiTelemetry.ps1 is uploaded and run over WMI for the
# counter snapshots.
#
# Two kinds of measurement are made:
#
#  1. A/B performance. diskspd runs the same 4K random mix twice: once with
#     telemetry enabled (the boot default) and once with it disabled through
#     the WMI SetEnabled method. Runs alternate order between rounds, and the
#     per-mode medians are compared. While telemetry is off the counters must
#     not move at all, which proves the switch took effect.
#
#  2. Counter validation. Known single-disk sequential write and read passes
#     are run with telemetry on, and the telemetry deltas (I/O counts, byte
#     counts, target attribution, status histogram, in-flight) are compared
#     with what diskspd reports. That is what makes "the stats make sense" a
#     checked result rather than an eyeball.
#
# Backends: --backend raw (default) uses preallocated raw files with
# cache=none, which measures the driver against real host storage. --backend
# null uses QEMU's null-co block driver, which removes storage from the
# picture and leaves the guest driver and QEMU's virtio-scsi path as the only
# cost, so a small telemetry overhead is easier to see. Both are useful: run
# raw for a realistic number, null to expose the CPU cost clearly.
#
# Usage:
#   Tools/perf/vioscsi_telemetry_perf.py                   # raw, 8 disks
#   Tools/perf/vioscsi_telemetry_perf.py --backend null
#   Tools/perf/vioscsi_telemetry_perf.py --boot-only       # smoke-test boot
#   Tools/perf/vioscsi_telemetry_perf.py --dry-run         # print QEMU argv
#   Tools/perf/vioscsi_telemetry_perf.py --aio io_uring \
#       --iothread 4 --iothread-vq                        # QEMU tuning
#   Tools/perf/vioscsi_telemetry_perf.py --host-baseline  # raw only
#
# Prerequisites, all present in the golden image already used by the
# qemu/scripts fuzz harnesses: qemu-guest-agent installed and running, the
# current vioscsi driver installed, and the matching TPM state under
# $VM_DIR/tpm. Nothing needs to be pre-staged in the guest; diskspd and the
# telemetry script are uploaded on every run.

import argparse
import base64
import copy
import dataclasses
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

HOME = Path(os.environ.get("HOME", str(Path.home())))
VM_DIR = Path(os.environ.get("VM_DIR", str(HOME / "VirtualMachines" / "qemu" / "windows_inject")))
GOLDEN_BOOT = VM_DIR / "boot.qcow2"
GOLDEN_VARS = VM_DIR / "OVMF_VARS.qcow2"
GOLDEN_TPM_DIR = VM_DIR / "tpm"
OVMF_CODE = Path(os.environ.get("OVMF_CODE", "/usr/share/edk2/ovmf/OVMF_CODE_4M.secboot.qcow2"))
OVMF_VARS_TEMPLATE = Path("/usr/share/edk2/ovmf/OVMF_VARS_4M.secboot.qcow2")

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TELEMETRY_SCRIPT = REPO_ROOT / "Tools" / "debug" / "GetVioScsiTelemetry.ps1"
DEFAULT_DISKSPD = Path("/home/tasleson/bench-win2025/diskspd/amd64/diskspd.exe")

DEFAULT_QEMU = "/usr/bin/qemu-system-x86_64"
DEFAULT_QEMU_IMG = "/usr/bin/qemu-img"
DEFAULT_FIO = "/usr/bin/fio"
PS_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
GUEST_TELEMETRY_SCRIPT = r"C:\Windows\Temp\GetVioScsiTelemetry.ps1"
GUEST_DISKSPD = r"C:\Windows\Temp\diskspd.exe"

CPU_MODEL = ("host,hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-vpindex,"
             "hv-synic,hv-stimer,hv-time,hv-ipi,hv-tlbflush")

SERIAL_PREFIX = "PERFVIOSCSI"
# Telemetry target IDs below QueueTargetCount are sharded per queue and
# aggregated into the shared target table when a WMI read starts. The budget
# is 64 KiB over all queues, so with 8 queues the first ~44 IDs are sharded,
# which comfortably covers the default 8 disks.
MAX_DISKS = 32

QGA_SENTINEL = b"\xff"
QGA_SYNC_TIMEOUT_S = 15.0
# Connecting to the guest-agent chardev before the guest has started the
# agent leaves commands queued in the virtio-serial port and desyncs the
# retry loop badly enough that it can fail for the whole boot. The agent is
# up within the first minute on this image, so give it that much before the
# first connection attempt and then retry slowly.
QGA_FIRST_ATTEMPT_S = 25.0
QGA_RETRY_INTERVAL_S = 5.0
# Sync ids must be unique for the life of the process, not per connection: a
# reply queued on an earlier connection can surface on a later one, and a
# reused id would make that stale reply look like this call's answer.
QGA_SYNC_IDS = itertools.count(1)
QGA_SEND_TIMEOUT_S = 30.0
QMP_TIMEOUT_S = 30.0
# QMP messages are newline-delimited JSON; QEMU is free to interleave async
# events, so a reply is only the object carrying "return" or "error".
QMP_SEND_TIMEOUT_S = 30.0
# /proc/<pid>/stat reports CPU time in clock ticks; this is the conversion to
# seconds. It is the same value for every process on the host.
CLK_TCK = int(os.sysconf("SC_CLK_TCK"))

# Guest-side PowerShell. Values are passed in through the guest-exec "env"
# list rather than interpolated into the script, so no quoting games.
PS_MAP_DISKS = r"""
$ErrorActionPreference = 'Stop'
$serials = "__SERIALS__".Split(',')
$out = @()
foreach ($s in $serials) {
    $d = Get-Disk | Where-Object { "$($_.SerialNumber)".Trim() -eq $s } | Select-Object -First 1
    if (-not $d) {
        $out += [pscustomobject]@{ serial = $s; present = $false }
        continue
    }
    if ($d.IsOffline) { Set-Disk -Number $d.Number -IsOffline $false }
    if ($d.IsReadOnly) { Set-Disk -Number $d.Number -IsReadOnly $false }
    $out += [pscustomobject]@{
        serial = $s
        present = $true
        number = [int]$d.Number
        size = [uint64]$d.Size
        bustype = [string]$d.BusType
        partition = [string]$d.PartitionStyle
    }
}
[pscustomobject]@{ disks = $out } | ConvertTo-Json -Depth 4 -Compress
"""

PS_SET_TELEMETRY = r"""
$ErrorActionPreference = 'Stop'
$enable = [uint32]__ENABLE__
$adapters = @(Get-CimInstance -Namespace root\wmi -ClassName VioScsiTelemetryGuid -ErrorAction Stop)
$names = @()
foreach ($a in $adapters) {
    Invoke-CimMethod -InputObject $a -MethodName SetEnabled `
        -Arguments @{ Enable = $enable } -ErrorAction Stop | Out-Null
    $names += [string]$a.InstanceName
}
[pscustomobject]@{
    enable = $enable
    adapters = $adapters.Count
    instances = $names
} | ConvertTo-Json -Depth 3 -Compress
"""

# Read every adapter's telemetry through the shipped parser (-PassThru) and
# reduce it to the fields this harness compares, so the reply stays small.
PS_SNAPSHOT = r"""
$ErrorActionPreference = 'Stop'
$script = '__TELEM_SCRIPT__'
$adapters = @(& $script -PassThru)
$result = @()
foreach ($t in $adapters) {
    $queues = @()
    foreach ($q in @($t.Queues)) {
        $queues += [pscustomobject]@{
            queue = [int]$q.Queue
            reads = [uint64]$q.Reads
            writes = [uint64]$q.Writes
            flushes = [uint64]$q.Flushes
            unmaps = [uint64]$q.Unmaps
            other = [uint64]$q.Other
            readbytes = [uint64]$q.ReadBytes
            writebytes = [uint64]$q.WriteBytes
            completions = [uint64]$q.Completions
            latencysumus = [uint64]$q.LatencySumUs
            minus = [uint64]$q.MinUs
            maxus = [uint64]$q.MaxUs
            inflighthwm = [uint32]$q.InFlightHwm
            queuefull = [uint64]$q.QueueFull
            inflight = [uint32]$q.InFlight
            slow1s = [uint64]$q.Slow1s
            slow5s = [uint64]$q.Slow5s
            slow30s = [uint64]$q.Slow30s
            # Telemetry v3 phases. A v1 driver has no such properties;
            # [uint64]$null is 0, so the counters stay frozen and simply do
            # not yield a phase average. A v2 driver is rejected by the
            # parser before this point, which the callers treat as "phases
            # unavailable".
            submitkick_sumus = [uint64]$q.SubmitToKickSumUs
            submitkick_count = [uint64]$q.SubmitToKickCount
            device_sumus = [uint64]$q.KickToUsedSumUs
            device_count = [uint64]$q.KickToUsedCount
            complete_sumus = [uint64]$q.UsedToCompleteSumUs
            complete_count = [uint64]$q.UsedToCompleteCount
            kicks = [uint64]$q.KickCount
            kicksskipped = [uint64]$q.KickSkippedCount
            wakeups = [uint64]$q.WakeupCount
            emptywakeups = [uint64]$q.EmptyWakeupCount
            # Telemetry v4; zero on a v1 or v3 driver.
            kicksdeferred = [uint64]$q.KickDeferredCount
            pollrounds = [uint64]$q.PollRoundCount
            pollempty = [uint64]$q.PollEmptyCount
        }
    }
    $targets = @()
    foreach ($x in @($t.Targets)) {
        if ($x.InFlight -or $x.Reads -or $x.Writes -or $x.Other -or $x.NoDevice -or
            $x.DeviceResets -or $x.LunResets) {
            $targets += [pscustomobject]@{
                target = [int]$x.Target
                inflight = [uint32]$x.InFlight
                reads = [uint64]$x.Reads
                writes = [uint64]$x.Writes
                other = [uint64]$x.Other
                readbytes = [uint64]$x.ReadBytes
                writebytes = [uint64]$x.WriteBytes
                completions = [uint64]$x.Completions
                latencysumus = [uint64]$x.LatencySumUs
                maxus = [uint64]$x.MaxUs
                slow1s = [uint64]$x.Slow1s
                slow5s = [uint64]$x.Slow5s
                slow30s = [uint64]$x.Slow30s
                busy = [uint64]$x.Busy
                aborted = [uint64]$x.Aborted
                nodevice = [uint64]$x.NoDevice
                errors = [uint64]$x.Errors
                invalidtarget = [uint64]$x.InvalidTarget
                deviceresets = [uint64]$x.DeviceResets
                lunresets = [uint64]$x.LunResets
            }
        }
    }
    $total = $t.Total
    $result += [pscustomobject]@{
        source = [string]$t.Source
        version = [int]$t.Version
        queuecount = [int]$t.QueueCount
        targetcount = [int]$t.TargetCount
        queues = $queues
        targets = $targets
        total = [pscustomobject]@{
            reads = [uint64]$total.Reads
            writes = [uint64]$total.Writes
            flushes = [uint64]$total.Flushes
            unmaps = [uint64]$total.Unmaps
            other = [uint64]$total.Other
            readbytes = [uint64]$total.ReadBytes
            writebytes = [uint64]$total.WriteBytes
            completions = [uint64]$total.Completions
            latencysumus = [uint64]$total.LatencySumUs
            inflighthwm = [uint32]$total.InFlightHwm
            queuefull = [uint64]$total.QueueFull
            inflight = [uint64]$total.InFlight
            slow1s = [uint64]$total.Slow1s
            slow5s = [uint64]$total.Slow5s
            slow30s = [uint64]$total.Slow30s
        }
        status = $t.Status
    }
}
[pscustomobject]@{ adapters = $result; timestamp = (Get-Date -Format o) } |
    ConvertTo-Json -Depth 8 -Compress
"""


class HarnessError(RuntimeError):
    pass


def log(message: str) -> None:
    print(f"[perf] {message}", flush=True)


def human_bytes(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+)\s*([KMGTP]?)i?B?\s*", value, re.IGNORECASE)
    if not match:
        raise argparse.ArgumentTypeError(f"bad size: {value!r}")
    number = int(match.group(1))
    suffix = match.group(2).upper()
    return number * (1024 ** ("KMGTP".index(suffix) + 1) if suffix else 1)


# ----------------------------------------------------------------------
# QEMU guest agent client
# ----------------------------------------------------------------------

class Qga:
    """JSON-lines client for one QGA unix socket.

    Every call is preceded by guest-sync-delimited so a late reply from an
    earlier timed-out command can never be mistaken for this one's.
    """

    def __init__(self, path: Path, timeout: float = 30.0):
        self.path = Path(path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(self.path))
        self._buf = b""

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _read_json(self, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            while b"\n" not in self._buf:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise HarnessError("guest agent reply timed out")
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise HarnessError("guest agent closed the connection")
                self._buf += chunk
            line, self._buf = self._buf.split(b"\n", 1)
            line = line.lstrip(QGA_SENTINEL).strip()
            if not line:
                continue
            try:
                return json.loads(line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                # The agent reports a parse error for the 0xff sentinel
                # itself; skip anything that is not a reply object.
                continue

    def _send(self, obj: dict) -> None:
        # _read_json leaves the socket timeout at whatever it had left; a
        # large guest-file-write value could otherwise hit that stale, tiny
        # budget while sending.
        self.sock.settimeout(QGA_SEND_TIMEOUT_S)
        self.sock.sendall(json.dumps(obj).encode() + b"\n")

    def call(self, execute: str, arguments: Optional[dict] = None,
             timeout: float = 30.0) -> dict:
        sync = next(QGA_SYNC_IDS)
        self.sock.settimeout(QGA_SEND_TIMEOUT_S)
        self.sock.sendall(
            QGA_SENTINEL
            + json.dumps({"execute": "guest-sync-delimited",
                          "arguments": {"id": sync}}).encode()
            + b"\n")
        deadline = time.monotonic() + QGA_SYNC_TIMEOUT_S
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HarnessError(
                    "guest agent did not answer guest-sync-delimited")
            msg = self._read_json(remaining)
            if msg.get("return") == sync:
                break
        request = {"execute": execute}
        if arguments is not None:
            request["arguments"] = arguments
        self._send(request)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HarnessError(f"guest agent did not answer {execute}")
            msg = self._read_json(remaining)
            if "return" in msg or "error" in msg:
                return msg

    def exec(self, path: str, args: list, env: Optional[dict] = None,
             capture: bool = True, timeout: float = 120.0) -> int:
        arguments: dict = {"path": path, "arg": args,
                           "capture-output": capture}
        if env:
            arguments["env"] = [f"{k}={v}" for k, v in env.items()]
        reply = self.call("guest-exec", arguments, timeout=timeout)
        if "error" in reply:
            raise HarnessError(f"guest-exec {path}: {reply['error']}")
        result = reply.get("return")
        pid = result.get("pid") if isinstance(result, dict) else None
        if pid is None:
            raise HarnessError(
                f"guest-exec {path}: unexpected reply {reply!r}")
        return pid

    def exec_wait(self, pid: int, timeout: float) -> dict:
        # Under a heavy workload the guest can take several seconds to get
        # the agent scheduled, and a single poll timeout is not a dead
        # agent. Keep polling: guest-sync-delimited on the next call makes
        # a late reply harmless. Only the overall deadline is fatal.
        deadline = time.monotonic() + timeout
        last_error: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                reply = self.call("guest-exec-status", {"pid": pid},
                                  timeout=5.0)
            except (OSError, HarnessError) as exc:
                last_error = exc
                time.sleep(1.0)
                continue
            if "error" in reply:
                raise HarnessError(f"guest-exec-status: {reply['error']}")
            status = reply.get("return")
            if not isinstance(status, dict):
                last_error = HarnessError(
                    f"unexpected guest-exec-status reply {reply!r}")
                time.sleep(0.5)
                continue
            if status.get("exited"):
                return status
            time.sleep(0.25)
        raise HarnessError(
            f"guest process {pid} did not finish in {timeout:.0f}s"
            + (f" (last agent error: {last_error})" if last_error else ""))

    def run(self, path: str, args: list, env: Optional[dict] = None,
            timeout: float = 120.0) -> tuple[int, str, str]:
        pid = self.exec(path, args, env=env, capture=True, timeout=timeout)
        status = self.exec_wait(pid, timeout=timeout)
        out = base64.b64decode(status.get("out-data") or "").decode(
            "utf-8", errors="replace")
        err = base64.b64decode(status.get("err-data") or "").decode(
            "utf-8", errors="replace")
        return int(status.get("exitcode", -1)), out, err

    def ps(self, script: str, env: Optional[dict] = None,
           timeout: float = 120.0) -> tuple[int, str, str]:
        encoded = base64.b64encode(script.encode("utf-16-le")).decode()
        return self.run(PS_EXE,
                        ["-NoProfile", "-NonInteractive", "-EncodedCommand",
                         encoded],
                        env=env, timeout=timeout)

    def put_file(self, local: Path, guest_path: str) -> None:
        data = Path(local).read_bytes()
        reply = self.call("guest-file-open",
                          {"path": guest_path, "mode": "wb"})
        if "error" in reply:
            raise HarnessError(
                f"guest-file-open {guest_path}: {reply['error']}")
        handle = reply["return"]
        try:
            for offset in range(0, len(data), 256 * 1024):
                chunk = data[offset:offset + 256 * 1024]
                reply = self.call("guest-file-write",
                                  {"handle": handle,
                                   "buf-b64": base64.b64encode(chunk).decode()},
                                  timeout=60.0)
                if "error" in reply:
                    raise HarnessError(
                        f"guest-file-write {guest_path}: {reply['error']}")
                if reply["return"].get("count") != len(chunk):
                    raise HarnessError(
                        f"guest-file-write {guest_path}: short write")
        finally:
            self.call("guest-file-close", {"handle": handle})


# ----------------------------------------------------------------------
# QEMU monitor (QMP) client
# ----------------------------------------------------------------------

class Qmp:
    """Minimal QMP client for the monitor socket the harness already creates.

    Only the synchronous request/response subset is needed: the capability
    handshake, query-blockstats for host block-layer counters, and quit.
    QEMU may interleave asynchronous events, so a reply is the first message
    carrying "return" or "error". One request is outstanding at a time.
    """

    def __init__(self, path: Path, timeout: float = QMP_TIMEOUT_S):
        self.path = Path(path)
        self.timeout = timeout
        self._buf = b""
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(str(self.path))
        except OSError as exc:
            raise HarnessError(
                f"cannot connect to QMP socket {self.path}: {exc}") from exc
        greeting = self._read_message(timeout)
        if not isinstance(greeting, dict) or "QMP" not in greeting:
            self.sock.close()
            raise HarnessError(
                f"unexpected QMP greeting on {self.path}: {greeting!r}")
        self._execute("qmp_capabilities", timeout=timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _read_message(self, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        while b"\n" not in self._buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HarnessError("QMP reply timed out")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout as exc:
                raise HarnessError("QMP reply timed out") from exc
            except OSError as exc:
                raise HarnessError(f"QMP read failed: {exc}") from exc
            if not chunk:
                raise HarnessError("QMP connection closed by QEMU")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        try:
            return json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise HarnessError(
                f"cannot parse QMP message {line[:200]!r}: {exc}") from exc

    def _execute(self, execute: str, arguments: Optional[dict] = None,
                 timeout: Optional[float] = None) -> Any:
        timeout = self.timeout if timeout is None else timeout
        request = {"execute": execute}
        if arguments is not None:
            request["arguments"] = arguments
        self.sock.settimeout(QMP_SEND_TIMEOUT_S)
        try:
            self.sock.sendall(json.dumps(request).encode() + b"\n")
        except OSError as exc:
            raise HarnessError(f"cannot send QMP {execute}: {exc}") from exc
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HarnessError(f"QMP did not answer {execute}")
            message = self._read_message(remaining)
            if "event" in message:
                continue
            if "error" in message:
                error = message["error"]
                detail = (error.get("desc") if isinstance(error, dict)
                          else str(error))
                raise HarnessError(f"QMP {execute}: {detail}")
            if "return" in message:
                return message["return"]

    def query_blockstats(self, timeout: Optional[float] = None) -> list:
        """Per-backend block statistics. Returns a list of entries."""
        result = self._execute("query-blockstats", timeout=timeout)
        if isinstance(result, dict):
            result = result.get("blockstats", result)
        if not isinstance(result, list):
            raise HarnessError(
                f"unexpected query-blockstats reply: {result!r}")
        return result

    def call(self, execute: str, arguments: Optional[dict] = None,
             timeout: Optional[float] = None) -> Any:
        """Run any synchronous monitor command and return its value."""
        return self._execute(execute, arguments, timeout)

    def quit(self) -> None:
        """Ask QEMU to exit. Best effort: it may close the socket first."""
        try:
            self._execute("quit", timeout=5.0)
        except HarnessError:
            pass
        self.close()


# ----------------------------------------------------------------------
# Host-side sampling (QMP blockstats and /proc CPU)
# ----------------------------------------------------------------------

BLK_DEVICE_RE = re.compile(r"^blk(\d+)$")
BLOCKSTATS_FIELDS = ("rd_operations", "wr_operations",
                     "rd_total_time_ns", "wr_total_time_ns")


def read_process_cpu(pid: int) -> tuple[list[tuple[int, str, int]], int]:
    """Per-thread (tid, comm, CPU ticks) plus the process total in ticks.

    Reads /proc/<pid>/task/*/stat. Threads that exit while the directory is
    being walked are skipped; a vanished process is a HarnessError because
    the caller is sampling a live QEMU.
    """
    task_dir = Path(f"/proc/{pid}/task")
    try:
        tids = sorted(int(entry.name) for entry in task_dir.iterdir())
    except OSError as exc:
        raise HarnessError(f"cannot read {task_dir}: {exc}") from exc
    threads = []
    for tid in tids:
        try:
            text = (task_dir / str(tid) / "stat").read_text()
        except OSError:
            continue  # the thread exited during the walk
        # comm is parenthesized and may itself contain spaces or ')', so
        # split at the last ')' and index from the state field.
        close = text.rfind(")")
        if close < 0:
            continue
        comm = text[text.find("(") + 1:close]
        fields = text[close + 1:].split()
        try:
            ticks = int(fields[11]) + int(fields[12])  # utime + stime
        except (IndexError, ValueError):
            continue
        threads.append((tid, comm, ticks))
    return threads, sum(ticks for _, _, ticks in threads)


def _blockstats_counters(entry: dict) -> dict:
    """Merge the counter maps a BlockStats entry may carry.

    QEMU has exposed these as top-level fields, under "stats", and under
    "q-stats" across versions; later maps override earlier ones.
    """
    merged: dict = {}
    for key in (None, "stats", "q-stats"):
        source = entry if key is None else entry.get(key)
        if isinstance(source, dict):
            merged.update(source)
    return merged


def blockstats_totals(entries: list) -> dict:
    """Sum the counters of backend nodes named blk<N> (the raw drives).

    Returns raw counters plus the per-node queue depth, if QEMU reported it.
    Each node is counted once even if both "device" and "node-name" match.
    """
    totals = {field: 0 for field in BLOCKSTATS_FIELDS}
    queue_depths = []
    nodes = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        numbers = []
        for key in ("device", "node-name"):
            match = BLK_DEVICE_RE.match(str(entry.get(key) or ""))
            if match:
                numbers.append(int(match.group(1)))
        if not numbers:
            continue
        node = numbers[0]
        if node in nodes:
            continue
        nodes.add(node)
        counters = _blockstats_counters(entry)
        for field in BLOCKSTATS_FIELDS:
            value = counters.get(field)
            if value is not None:
                try:
                    totals[field] += int(value)
                except (TypeError, ValueError):
                    pass
        for key in ("queue_depth", "queue-depth"):
            value = counters.get(key)
            if value is not None:
                try:
                    queue_depths.append(int(value))
                except (TypeError, ValueError):
                    pass
                break
    totals["nodes"] = sorted(nodes)
    # Sum across nodes: this is the total outstanding I/O the host has for
    # the workload, not one device's depth.
    totals["queue_depth"] = sum(queue_depths) if queue_depths else None
    return totals


def blockstats_rates(before: dict, after: dict, elapsed_s: float) -> dict:
    """Convert two blockstats_totals() snapshots into rates and latencies."""
    if elapsed_s <= 0:
        raise HarnessError("blockstats window has no duration")
    read_ops = max(0, int(after["rd_operations"]) - int(before["rd_operations"]))
    write_ops = max(0, int(after["wr_operations"]) -
                    int(before["wr_operations"]))
    read_ns = max(0, int(after["rd_total_time_ns"]) -
                  int(before["rd_total_time_ns"]))
    write_ns = max(0, int(after["wr_total_time_ns"]) -
                   int(before["wr_total_time_ns"]))
    ops = read_ops + write_ops
    total_ns = read_ns + write_ns
    return {
        "elapsed_s": elapsed_s,
        "rd_operations": read_ops,
        "wr_operations": write_ops,
        "operations": ops,
        "ops_per_s": ops / elapsed_s,
        "rd_ops_per_s": read_ops / elapsed_s,
        "wr_ops_per_s": write_ops / elapsed_s,
        "rd_avg_lat_ms": (read_ns / read_ops / 1e6) if read_ops else None,
        "wr_avg_lat_ms": (write_ns / write_ops / 1e6) if write_ops else None,
        "avg_lat_ms": (total_ns / ops / 1e6) if ops else None,
        "queue_depth": after.get("queue_depth"),
        "nodes": after.get("nodes", []),
    }


# ----------------------------------------------------------------------
# diskspd output parsing
# ----------------------------------------------------------------------

TOTAL_RE = re.compile(
    r"^total:\s+(\d+)\s*\|\s*(\d+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)"
    r"\s*\|\s*([\d.]+)", re.M)
SECTION_RE = re.compile(r"^(Total IO|Read IO|Write IO)\s*$", re.M)
ROW_RE = re.compile(
    r"^\s*\d+\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*([\d.]+)\s*\|\s*([\d.]+)"
    r"\s*\|\s*([\d.]+)\s*\|.*#(\d+)")
PERCENTILE_RE = re.compile(
    r"^\s*(\d+)th\s*\|\s*[\d.]+\s*\|\s*[\d.]+\s*\|\s*([\d.]+)", re.M)
CPU_RE = re.compile(
    r"^\s*avg\.\s*\|\s*([\d.]+)%\s*\|\s*([\d.]+)%\s*\|\s*([\d.]+)%"
    r"\s*\|\s*([\d.]+)%", re.M)


def parse_diskspd(text: str) -> dict:
    sections: dict[str, dict] = {}
    marks = list(SECTION_RE.finditer(text))
    for index, mark in enumerate(marks):
        start = mark.end()
        end = marks[index + 1].start() if index + 1 < len(marks) else len(text)
        match = TOTAL_RE.search(text, start, end)
        if match:
            sections[mark.group(1)] = {
                "bytes": int(match.group(1)),
                "ios": int(match.group(2)),
                "mib_s": float(match.group(3)),
                "iops": float(match.group(4)),
                "avg_lat_ms": float(match.group(5)),
            }
    per_drive: dict[str, dict[int, dict]] = {"Total IO": {},
                                             "Read IO": {},
                                             "Write IO": {}}
    current = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in per_drive:
            current = stripped
            continue
        if current is None:
            continue
        match = ROW_RE.match(line)
        if match:
            drive = int(match.group(6))
            byte_count = int(match.group(1))
            ios = int(match.group(2))
            previous = per_drive[current].get(
                drive, {"bytes": 0, "ios": 0, "mib_s": 0.0, "iops": 0.0,
                        "avg_lat_ms": 0.0, "lat_weight": 0})
            previous["bytes"] += byte_count
            previous["ios"] += ios
            previous["mib_s"] += float(match.group(3))
            previous["iops"] += float(match.group(4))
            # Several rows can name the same drive (one per thread); weight
            # the average latency by that row's I/O count.
            previous["lat_weight"] += float(match.group(5)) * ios
            previous["avg_lat_ms"] = (previous["lat_weight"] / previous["ios"]
                                      if previous["ios"] else 0.0)
            per_drive[current][drive] = previous
    percentiles = {int(m.group(1)): float(m.group(2))
                   for m in PERCENTILE_RE.finditer(text)}
    cpu = CPU_RE.search(text)
    result = {"sections": sections, "per_drive": per_drive,
              "percentiles": percentiles}
    if cpu:
        result["cpu"] = {"usage": float(cpu.group(1)),
                         "user": float(cpu.group(2)),
                         "kernel": float(cpu.group(3)),
                         "idle": float(cpu.group(4))}
    return result


# ----------------------------------------------------------------------
# fio output parsing (host baseline)
# ----------------------------------------------------------------------

FIO_DIRECTION_RE = re.compile(
    r"^\s{2}(read|write):\s+IOPS=([\d.]+[kKmMgGtT]?),\s+BW=([\d.]+[KMGTP]?)iB/s")
FIO_LAT_RE = re.compile(
    r"^\s+lat \((\w+)\):.*\bavg=\s*([\d.]+)")
FIO_IOPS_AVG_RE = re.compile(r"^\s+iops\s*:\s+.*\bavg=\s*([\d.]+)")
FIO_BW_AVG_RE = re.compile(
    r"^\s+bw\s+\(\s*([KMGTP]?)iB/s\):.*\bavg=\s*([\d.]+)")
FIO_LAT_UNIT_MS = {"nsec": 1e-6, "usec": 1e-3, "msec": 1.0, "sec": 1000.0}


def _scaled_number(text: str) -> float:
    """Parse fio's 988k / 1.2M style counters into a plain float."""
    match = re.fullmatch(r"\s*([\d.]+)\s*([kKmMgGtTpP]?)\s*", text)
    if not match:
        raise ValueError(f"bad fio number: {text!r}")
    suffix = match.group(2).lower()
    scale = {"": 1, "k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12,
             "p": 1e15}[suffix]
    return float(match.group(1)) * scale


def _scaled_binary(text: str) -> float:
    """Parse a fio bandwidth suffix (3861M) into MiB/s."""
    match = re.fullmatch(r"\s*([\d.]+)\s*([kKmMgGtTpP]?)\s*", text)
    if not match:
        raise ValueError(f"bad fio bandwidth: {text!r}")
    suffix = match.group(2).lower()
    scale = {"": 1.0 / (1024 * 1024), "k": 1.0 / 1024, "m": 1.0,
             "g": 1024.0, "t": 1024.0 ** 2, "p": 1024.0 ** 3}[suffix]
    return float(match.group(1)) * scale


def parse_fio(text: str) -> dict:
    """Extract read/write IOPS, bandwidth and latency from fio's report.

    Walks the direction blocks line by line rather than matching the whole
    report. The aggregate "iops : ... avg=" and "bw (...) : ... avg=" lines
    are preferred when present because they are not rounded like the
    "IOPS=988k" header line.
    """
    directions: dict[str, dict] = {}
    current: Optional[dict] = None
    for line in text.splitlines():
        match = FIO_DIRECTION_RE.match(line)
        if match:
            current = {
                "iops": _scaled_number(match.group(2)),
                "mib_s": _scaled_binary(match.group(3)),
                "avg_lat_ms": None,
            }
            directions[match.group(1)] = current
            continue
        if current is None:
            continue
        match = FIO_IOPS_AVG_RE.match(line)
        if match:
            current["iops"] = float(match.group(1))
            continue
        match = FIO_BW_AVG_RE.match(line)
        if match:
            unit = match.group(1).upper()
            value = float(match.group(2))
            current["mib_s"] = value * {
                "": 1.0 / (1024 * 1024), "K": 1.0 / 1024, "M": 1.0,
                "G": 1024.0, "T": 1024.0 ** 2, "P": 1024.0 ** 3}[unit]
            continue
        match = FIO_LAT_RE.match(line)
        if match:
            unit = match.group(1).lower()
            if unit in FIO_LAT_UNIT_MS:
                current["avg_lat_ms"] = (float(match.group(2)) *
                                         FIO_LAT_UNIT_MS[unit])
    if not directions:
        return {}
    read = directions.get("read", {"iops": 0.0, "mib_s": 0.0,
                                   "avg_lat_ms": None})
    write = directions.get("write", {"iops": 0.0, "mib_s": 0.0,
                                     "avg_lat_ms": None})
    total_iops = read["iops"] + write["iops"]
    latencies = [(read["iops"], read["avg_lat_ms"]),
                 (write["iops"], write["avg_lat_ms"])]
    weighted = [(iops, lat) for iops, lat in latencies
                if lat is not None and iops]
    avg_lat = (sum(iops * lat for iops, lat in weighted) /
               sum(iops for iops, _ in weighted)) if weighted else None
    return {
        "read": read,
        "write": write,
        "total": {
            "iops": total_iops,
            "mib_s": read["mib_s"] + write["mib_s"],
            "avg_lat_ms": avg_lat,
        },
    }


# ----------------------------------------------------------------------
# Telemetry snapshot handling
# ----------------------------------------------------------------------

COUNTER_FIELDS = (
    "reads", "writes", "flushes", "unmaps", "other", "readbytes",
    "writebytes", "completions", "latencysumus", "queuefull", "slow1s",
    "slow5s", "slow30s",
    # Telemetry v3 phase sums and counts. They are zero on a v1 driver.
    # Average phase latency is delta_sum / delta_count; that derivation is
    # left to the caller so this stays a plain counter delta.
    "submitkick_sumus", "submitkick_count",
    "device_sumus", "device_count",
    "complete_sumus", "complete_count",
    "kicks", "kicksskipped", "wakeups", "emptywakeups",
    # Telemetry v4: KickBatch and CompletionPollUs experiment counters.
    "kicksdeferred", "pollrounds", "pollempty",
)
# Per-target entries have no phase or kick counters, so do not inherit the
# queue-only fields above: every target delta would carry 12 always-zero
# fields.
TARGET_COUNTER_FIELDS = (
    "reads", "writes", "flushes", "unmaps", "other", "readbytes",
    "writebytes", "completions", "latencysumus", "queuefull", "slow1s",
    "slow5s", "slow30s",
    "busy", "aborted", "nodevice", "errors", "invalidtarget",
    "deviceresets", "lunresets",
)


def snapshot(qga: Qga) -> dict:
    # Values go into the script text, not the guest-exec env: QGA replaces the
    # entire child environment with whatever "env" it is given, and a
    # PowerShell without SystemRoot/PSModulePath cannot load its own modules.
    script = PS_SNAPSHOT.replace("__TELEM_SCRIPT__", GUEST_TELEMETRY_SCRIPT)
    rc, out, err = qga.ps(script, timeout=120.0)
    if rc != 0:
        raise HarnessError(f"telemetry snapshot failed (exit {rc}): {err}")
    try:
        data = json.loads(out.strip())
    except json.JSONDecodeError as exc:
        raise HarnessError(
            f"cannot parse telemetry snapshot: {exc}\n{out[:2000]}") from exc
    # Keep the warning text: an empty adapter list is usually the parser
    # reporting why it could not read one, and that message is on stderr.
    data["_stderr"] = err.strip()
    return data


def deltas(pre: dict, post: dict) -> dict:
    """Per-adapter, per-queue and per-target counter deltas between two
    snapshots. Target IDs present in only one snapshot start from zero."""
    adapters = []
    before_by_source = {a.get("source"): a
                        for a in pre.get("adapters") or []}
    for after in post.get("adapters") or []:
        # Match by adapter identity, not by list position: WMI enumeration
        # order is not guaranteed to be stable between two reads.
        before = before_by_source.get(after.get("source"), {})
        queues = []
        before_queues = {int(q["queue"]): q for q in before.get("queues") or []}
        for queue in after.get("queues") or []:
            old = before_queues.get(int(queue["queue"]), {})
            queues.append({"queue": int(queue["queue"]),
                           **{f: int(queue[f]) - int(old.get(f, 0))
                              for f in COUNTER_FIELDS},
                           "inflight": int(queue.get("inflight", 0)),
                           "inflighthwm": int(queue.get("inflighthwm", 0))})
        targets = []
        before_targets = {int(t["target"]): t for t in before.get("targets") or []}
        after_targets = {int(t["target"]): t for t in after.get("targets") or []}
        for target_id in sorted(set(before_targets) | set(after_targets)):
            new = after_targets.get(target_id, {})
            old = before_targets.get(target_id, {})
            targets.append({"target": target_id,
                            **{f: int(new.get(f, 0)) - int(old.get(f, 0))
                               for f in TARGET_COUNTER_FIELDS},
                            "inflight": int(new.get("inflight", 0))})
        total = {}
        old_total = before.get("total") or {}
        for field in COUNTER_FIELDS:
            total[field] = int((after.get("total") or {}).get(field, 0)) - \
                int(old_total.get(field, 0))
        old_status = before.get("status") or {}
        status = {}
        for name, value in (after.get("status") or {}).items():
            status[name] = int(value) - int(old_status.get(name, 0))
        adapters.append({"source": after.get("source"),
                         "version": after.get("version"),
                         "queuecount": after.get("queuecount"),
                         "queues": queues,
                         "targets": targets,
                         "total": total,
                         "status": status})
    return {"adapters": adapters}


def sum_adapters(delta: dict, field: str) -> int:
    return sum(int(a["total"].get(field, 0)) for a in delta["adapters"])


def sum_targets(delta: dict, field: str) -> int:
    return sum(int(t.get(field, 0))
               for a in delta["adapters"] for t in a["targets"])


def sum_queues(delta: dict, field: str) -> int:
    return sum(int(q.get(field, 0))
               for a in delta["adapters"] for q in a["queues"])


def status_total(delta: dict) -> int:
    return sum(int(v) for a in delta["adapters"]
               for v in (a["status"] or {}).values())


def status_named(delta: dict, name: str) -> int:
    return sum(int((a["status"] or {}).get(name, 0))
               for a in delta["adapters"])


def delta_is_zero(delta: dict) -> bool:
    for adapter in delta["adapters"]:
        if any(int(v) for v in adapter["total"].values()):
            return False
        if any(int(v) for v in (adapter.get("status") or {}).values()):
            return False
        if any(int(q[f]) for q in adapter["queues"] for f in COUNTER_FIELDS):
            return False
        if any(int(t[f]) for t in adapter["targets"]
               for f in TARGET_COUNTER_FIELDS):
            return False
    return True


# ----------------------------------------------------------------------
# VM lifecycle
# ----------------------------------------------------------------------

@dataclasses.dataclass
class Config:
    qemu: str
    qemu_img: str
    golden_boot: Path
    golden_vars: Path
    ovmf_code: Path
    golden_tpm_dir: Path
    telemetry_script: Path
    diskspd: Path
    run_dir: Path
    backend: str
    disks: int
    disk_size: int
    cpus: int
    ram: str
    rounds: int
    duration: int
    warmup: int
    threads: int
    queue_depth: int
    write_percent: int
    block_size: str
    seed: int
    boot_timeout: float
    keep_vm: bool
    boot_only: bool
    dry_run: bool
    # QEMU sub-configuration. The defaults reproduce the harness's original
    # command line exactly.
    aio: str = "threads"
    # "none" reproduces the original command line; "writeback" lets the host
    # page cache absorb writes, which splits QEMU write submission cost from
    # host-side write behavior.
    cache: str = "none"
    iothread: int = 0
    iothread_vq: bool = False
    scsi_model: str = "virtio-scsi-pci"
    host_baseline: bool = False
    # AIO engine for the host fio baseline. libaio is the conventional
    # O_DIRECT comparison on Linux and is selectable so a run can be matched
    # to the QEMU aio mode under test.
    host_fio_engine: str = "libaio"
    # fallocate() creates unwritten extents, which read as zero without I/O.
    # Fully writing the raw files first keeps host and guest reads on real
    # storage instead of inflating both sides unevenly.
    prefill_raw: bool = False
    # diskspd -Sh disables the Windows write cache (write-through/FUA). It is
    # on by default because that is what the A/B harness always used; turn it
    # off to compare against a host fio run that does not force write-through.
    diskspd_write_through: bool = True
    # Raw block device to expose as the single data disk instead of creating
    # files under run_dir. Used to compare a file on a filesystem with the
    # block device directly. The device is not formatted or cleaned up here.
    raw_device: Optional[str] = None
    # Data disk frontend: virtio-scsi (vioscsi) or virtio-blk (viostor).
    # The latter is used to compare the two virtio transports on the same
    # backing; vioscsi telemetry is unavailable in that mode.
    data_model: str = "scsi"


@dataclasses.dataclass
class Disk:
    index: int
    serial: str
    path: Optional[Path] = None


def disk_serial(index: int) -> str:
    return f"{SERIAL_PREFIX}{index:02d}"


# ----------------------------------------------------------------------
# Host fio baseline
# ----------------------------------------------------------------------

def build_fio_argv(cfg: Config) -> list:
    """The host-side comparison workload: same files, same I/O shape."""
    argv = [
        DEFAULT_FIO,
        "--name=vioscsi-host-baseline",
        "--direct=1",
        f"--ioengine={cfg.host_fio_engine}",
        "--rw=randrw",
        f"--rwmixread={100 - cfg.write_percent}",
        f"--bs={cfg.block_size}",
        f"--iodepth={cfg.queue_depth}",
        f"--numjobs={cfg.disks}",
        "--time_based",
        f"--runtime={cfg.duration}",
        f"--ramp_time={cfg.warmup}",
        "--group_reporting",
    ]
    if cfg.raw_device is not None:
        # The raw device has no files to iterate: one job over the same
        # extent the guest sees.
        argv += [f"--filename={cfg.raw_device}",
                 f"--size={cfg.disk_size}"]
    else:
        argv += ["--filename_format=data$jobnum.raw",
                 f"--directory={cfg.run_dir}"]
    if cfg.diskspd_write_through:
        # Match the guest's diskspd -Sh write-through semantics. Without this
        # the host baseline lets the device absorb writes while the guest
        # forces every write through, which is not a fair comparison.
        argv.append("--sync=1")
    return argv


def run_host_baseline(cfg: Config) -> dict:
    """Run fio over the same raw files, before any VM touches them."""
    if cfg.backend != "raw":
        raise HarnessError("--host-baseline requires --backend raw")
    fio = Path(DEFAULT_FIO)
    if not fio.exists():
        raise HarnessError(
            f"fio not found: {fio}; it is required for --host-baseline")
    argv = build_fio_argv(cfg)
    log("host baseline: " + shlex.join(argv))
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True,
            timeout=cfg.duration + cfg.warmup + 180)
    except subprocess.TimeoutExpired as exc:
        raise HarnessError(
            f"fio did not finish in {cfg.duration + cfg.warmup + 180}s"
        ) from exc
    if completed.returncode != 0:
        raise HarnessError(
            f"fio failed (exit {completed.returncode}):\n"
            f"{(completed.stderr or completed.stdout)[-2000:]}")
    parsed = parse_fio(completed.stdout)
    if not parsed:
        raise HarnessError(
            "cannot parse fio output; expected read/write IOPS lines:\n"
            f"{completed.stdout[-2000:]}")
    parsed["command"] = shlex.join(argv)
    parsed["exitcode"] = completed.returncode
    parsed["stderr"] = completed.stderr.strip()
    totals = parsed["total"]
    latency = totals.get("avg_lat_ms")
    latency_text = f", avg {latency:.3f} ms" if latency is not None else ""
    log(f"host baseline: {totals['iops']:.0f} IOPS, "
        f"{totals['mib_s']:.1f} MiB/s{latency_text}")
    return parsed


def build_qemu_argv(cfg: Config) -> list:
    run = cfg.run_dir
    argv = [
        cfg.qemu,
        "-name", "vioscsi-telemetry-perf",
        "-machine", "q35,accel=kvm,smm=on",
        "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-cpu", CPU_MODEL,
        "-smp", str(cfg.cpus),
        "-m", cfg.ram,
        "-drive", f"if=pflash,format=qcow2,unit=0,"
                  f"file={cfg.ovmf_code},readonly=on",
        "-drive", f"if=pflash,format=qcow2,unit=1,"
                  f"file={run / 'OVMF_VARS.qcow2'}",
        "-chardev", f"socket,id=chrtpm,path={run / 'swtpm.sock'}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
        "-device", "tpm-crb,tpmdev=tpm0",
        "-display", "none",
        "-vga", "std",
        "-qmp", f"unix:{run / 'qmp.sock'},server=on,wait=off",
        "-chardev", f"socket,path={run / 'qga.sock'},server=on,wait=off,id=qga0",
        "-device", "virtio-serial",
        "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
        "-device", "ahci,id=ahci0",
        "-blockdev", f"driver=file,filename={run / 'boot-overlay.qcow2'},"
                     f"node-name=bootfile",
        "-blockdev", "driver=qcow2,file=bootfile,node-name=bootraw",
        "-device", "ide-hd,bus=ahci0.0,drive=bootraw,bootindex=0,id=disk0",
    ]
    # A single iothread is an ordinary controller property. More than one,
    # with --iothread-vq, needs iothread-vq-mapping, which only the JSON
    # -device form can express. vq indices here are request-queue indices
    # 0..num_queues-1, not absolute virtqueue numbers: the control and event
    # queues are not mapped.
    iothreads = [f"ioth{i}" for i in range(cfg.iothread)]
    for iothread_id in iothreads:
        argv += ["-object", f"iothread,id={iothread_id}"]
    if cfg.data_model == "blk":
        pass  # no SCSI controller; one virtio-blk-pci is added per disk
    elif cfg.iothread_vq:
        # Map each request queue round-robin. If more iothreads were asked
        # for than there are queues, the extra ones get no group rather than
        # an empty "vqs" list, which QEMU rejects.
        groups: list[dict] = []
        for vq in range(cfg.cpus):
            group_index = vq % len(iothreads)
            if group_index == len(groups):
                groups.append({"iothread": iothreads[group_index],
                               "vqs": []})
            groups[group_index]["vqs"].append(vq)
        controller = {
            "driver": cfg.scsi_model,
            "id": "scsi0",
            "num_queues": cfg.cpus,
            "iothread-vq-mapping": groups,
        }
        argv += ["-device", json.dumps(controller, separators=(",", ":"))]
    else:
        controller = f"{cfg.scsi_model},id=scsi0,num_queues={cfg.cpus}"
        if cfg.iothread:
            controller += ",iothread=ioth0"
        argv += ["-device", controller]
    for index in range(cfg.disks):
        node = f"blk{index}"
        if cfg.backend == "null":
            argv += ["-blockdev",
                     f"driver=null-co,node-name={node},size={cfg.disk_size}"]
        else:
            path = cfg.raw_device if cfg.raw_device is not None \
                else str(run / f"data{index}.raw")
            argv += ["-drive",
                     f"if=none,id={node},file={path},"
                     f"format=raw,cache={cfg.cache},aio={cfg.aio}"]
        if cfg.data_model == "blk":
            argv += ["-device",
                     f"virtio-blk-pci,drive={node},"
                     f"serial={disk_serial(index)},id=blkdev{index},"
                     f"num-queues={cfg.cpus}"]
            continue
        # One SCSI target per disk: the telemetry target table is keyed by
        # SRB_TARGET_ID, so this is what makes per-target validation possible.
        # QEMU realizes legacy comma-form -device entries before JSON
        # entries, so once the controller is JSON the disks attached to it
        # must be JSON too; otherwise the scsi0.0 bus does not exist yet.
        if cfg.iothread_vq:
            disk = {
                "driver": "scsi-hd",
                "drive": node,
                "bus": "scsi0.0",
                "scsi-id": index,
                "lun": 0,
                "serial": disk_serial(index),
                "id": f"scsi_hd{index}",
            }
            argv += ["-device", json.dumps(disk, separators=(",", ":"))]
        else:
            argv += ["-device",
                     f"scsi-hd,drive={node},bus=scsi0.0,scsi-id={index},lun=0,"
                     f"serial={disk_serial(index)},id=scsi_hd{index}"]
    return argv


def prefill_raw_file(cfg: Config, path: Path) -> None:
    """Write the whole raw file so its extents are not sparse.

    An unwritten extent reads as zero without touching the block device.
    With a random-read workload that makes both the host fio baseline and the
    guest workload unrealistically fast, and not by the same amount.
    """
    mib = max(1, (cfg.disk_size + (1 << 20) - 1) // (1 << 20))
    log(f"prefilling {path.name} with {mib} MiB")
    subprocess.run(["dd", "if=/dev/zero", f"of={path}", "bs=1M",
                    f"count={mib}", "conv=fsync", "status=none"],
                   check=True)
    # dd rounds up to a whole MiB; restore the exact configured size.
    subprocess.run(["truncate", "-s", str(cfg.disk_size), str(path)],
                   check=True)


def prepare_run_dir(cfg: Config) -> list[Disk]:
    run = cfg.run_dir
    run.mkdir(parents=True, exist_ok=True)
    if cfg.raw_device is not None:
        disks = [Disk(index=0, serial=disk_serial(0),
                      path=Path(cfg.raw_device))]
        # The raw device needs no overlay or data files, but the adapter and
        # boot path are the same, so only the data-disk setup is skipped.
    else:
        disks = None
    if cfg.backend == "raw" and cfg.raw_device is None:
        for index in range(cfg.disks):
            path = run / f"data{index}.raw"
            if not path.exists():
                subprocess.run(["fallocate", "-l", str(cfg.disk_size), str(path)],
                               check=True)
                if cfg.prefill_raw:
                    prefill_raw_file(cfg, path)
    overlay = run / "boot-overlay.qcow2"
    if overlay.exists():
        overlay.unlink()
    subprocess.run([cfg.qemu_img, "create", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(cfg.golden_boot.resolve()), str(overlay)],
                   check=True, capture_output=True, text=True)
    if cfg.golden_vars.exists():
        shutil.copy2(cfg.golden_vars, run / "OVMF_VARS.qcow2")
    else:
        shutil.copy2(OVMF_VARS_TEMPLATE, run / "OVMF_VARS.qcow2")
    local_tpm = run / "tpm"
    shutil.rmtree(local_tpm, ignore_errors=True)
    shutil.copytree(cfg.golden_tpm_dir, local_tpm,
                    ignore=shutil.ignore_patterns(".lock"))
    if disks is not None:
        return disks
    return [Disk(index=index, serial=disk_serial(index),
                 path=(run / f"data{index}.raw"
                       if cfg.backend == "raw" else None))
            for index in range(cfg.disks)]


def start_swtpm(cfg: Config) -> subprocess.Popen:
    sock = cfg.run_dir / "swtpm.sock"
    if sock.exists():
        sock.unlink()
    log_path = cfg.run_dir / "swtpm.log"
    with log_path.open("wb") as log_file:
        proc = subprocess.Popen(
            ["swtpm", "socket", "--tpmstate",
             f"dir={cfg.run_dir / 'tpm'}",
             "--ctrl", f"type=unixio,path={sock}", "--tpm2"],
            stdout=log_file, stderr=subprocess.STDOUT)
    for _ in range(100):
        if sock.exists():
            return proc
        code = proc.poll()
        if code is not None:
            raise HarnessError(
                f"swtpm exited with {code}:\n"
                f"{log_path.read_text(errors='replace')}")
        time.sleep(0.1)
    proc.kill()
    raise HarnessError("swtpm did not create its control socket")


def wait_for_qga(cfg: Config) -> Qga:
    last: Optional[Exception] = None
    # Give the guest time to start the agent before the first connection:
    # commands sent earlier sit in the virtio-serial port and desync it.
    # Keep the wait inside the overall budget, and make at least one attempt
    # even when the caller asked for a very short timeout.
    time.sleep(min(QGA_FIRST_ATTEMPT_S, max(1.0, cfg.boot_timeout / 2.0)))
    deadline = time.monotonic() + cfg.boot_timeout
    while True:
        if (cfg.run_dir / "qga.sock").exists():
            qga: Optional[Qga] = None
            try:
                qga = Qga(cfg.run_dir / "qga.sock")
                reply = qga.call("guest-ping", timeout=10.0)
                if isinstance(reply.get("return"), dict):
                    return qga
                last = HarnessError(f"unexpected guest-ping reply {reply!r}")
            except Exception as exc:  # noqa: BLE001 - retry every failure
                last = exc
            if qga is not None:
                qga.close()
        if time.monotonic() >= deadline:
            break
        time.sleep(QGA_RETRY_INTERVAL_S)
    raise HarnessError(f"guest agent never answered: {last}")


def guest_map_disks(qga: Qga, disks: list[Disk],
                    timeout: float = 90.0) -> dict[str, dict]:
    serials = ",".join(d.serial for d in disks)
    deadline = time.monotonic() + timeout
    last: dict[str, dict] = {}
    last_error = ""
    while time.monotonic() < deadline:
        try:
            rc, out, err = qga.ps(
                PS_MAP_DISKS.replace("__SERIALS__", serials), timeout=60.0)
        except (OSError, HarnessError) as exc:
            last_error = str(exc)
            time.sleep(2.0)
            continue
        if rc != 0:
            # The Storage module can fail its first use while the guest is
            # still settling after boot; that is transient, so retry.
            last_error = err.strip() or out.strip()
            time.sleep(2.0)
            continue
        try:
            mapping = json.loads(out.strip())
        except json.JSONDecodeError as exc:
            last_error = f"cannot parse disk map: {exc}"
            time.sleep(2.0)
            continue
        last = {entry["serial"]: entry for entry in mapping.get("disks", [])}
        if all(entry.get("present") for entry in last.values()) and \
                len(last) == len(disks):
            return last
        time.sleep(2.0)
    missing = [d.serial for d in disks
               if not last.get(d.serial, {}).get("present")]
    raise HarnessError(
        f"guest never enumerated these disks: {missing}"
        + (f" (last error: {last_error})" if last_error else ""))


def set_telemetry(qga: Qga, enable: bool) -> dict:
    script = PS_SET_TELEMETRY.replace("__ENABLE__", "1" if enable else "0")
    rc, out, err = qga.ps(script, timeout=60.0)
    if rc != 0:
        raise HarnessError(
            f"SetEnabled({1 if enable else 0}) failed (exit {rc}): {err}")
    try:
        return json.loads(out.strip())
    except json.JSONDecodeError as exc:
        raise HarnessError(f"cannot parse SetEnabled reply: {exc}\n{out}") from exc


def start_vm(cfg: Config) -> tuple[subprocess.Popen, Qga]:
    argv = build_qemu_argv(cfg)
    log_path = cfg.run_dir / "qemu.log"
    log_file = log_path.open("wb")
    log(f"starting QEMU: {argv[0]}")
    proc = subprocess.Popen(argv, stdout=log_file, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL)
    log_file.close()
    try:
        qga = wait_for_qga(cfg)
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        raise
    return proc, qga


def stop_vm(cfg: Config, proc: subprocess.Popen, qga: Optional[Qga]) -> None:
    if proc.poll() is None and qga is not None:
        try:
            qga.call("guest-shutdown", {"mode": "powerdown"}, timeout=10.0)
        except Exception:
            pass
    try:
        proc.wait(timeout=120)
    except subprocess.TimeoutExpired:
        log("guest did not power off; terminating QEMU")
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    if qga is not None:
        qga.close()


def cleanup_run_dir(cfg: Config) -> None:
    if cfg.keep_vm:
        return
    for name in ("boot-overlay.qcow2", "OVMF_VARS.qcow2", "swtpm.sock",
                 "qga.sock", "qmp.sock"):
        path = cfg.run_dir / name
        if path.exists():
            path.unlink()
    shutil.rmtree(cfg.run_dir / "tpm", ignore_errors=True)
    if cfg.backend == "raw":
        for index in range(cfg.disks):
            path = cfg.run_dir / f"data{index}.raw"
            if path.exists():
                path.unlink()


# ----------------------------------------------------------------------
# Guest workload
# ----------------------------------------------------------------------

def diskspd_args(cfg: Config, drive_numbers: list[int], duration: int,
                 warmup: int, random_io: bool, write_percent: int,
                 block_size: str, threads: int, queue_depth: int) -> list:
    args = [
        f"-b{block_size}",
        f"-w{write_percent}",
        f"-o{queue_depth}",
        # diskspd -t is threads *per target*: with N drives the process gets
        # N * threads worker threads. Keep it explicit and one per drive by
        # default so the total outstanding count is predictable.
        f"-t{max(1, threads)}",
        f"-d{duration}",
        f"-W{warmup}",
        "-L",           # latency distribution
        f"-z{cfg.seed}",
    ]
    if cfg.diskspd_write_through:
        # Do not let the Windows write cache absorb writes; this makes the
        # guest writes write-through, which a host fio run without O_SYNC
        # does not do.
        args.append("-Sh")
    args.append("-r" if random_io else "-s")
    args.extend(f"#{number}" for number in drive_numbers)
    return args


def run_diskspd(cfg: Config, qga: Qga, drive_numbers: list[int],
                duration: int, warmup: int, random_io: bool,
                write_percent: Optional[int] = None,
                block_size: Optional[str] = None,
                threads: Optional[int] = None,
                queue_depth: Optional[int] = None) -> dict:
    args = diskspd_args(
        cfg, drive_numbers, duration, warmup, random_io,
        cfg.write_percent if write_percent is None else write_percent,
        block_size or cfg.block_size,
        cfg.threads if threads is None else threads,
        cfg.queue_depth if queue_depth is None else queue_depth)
    log(f"diskspd {' '.join(args)}")
    rc, out, err = qga.run(GUEST_DISKSPD, args, timeout=duration + warmup + 180)
    parsed = parse_diskspd(out)
    parsed["exitcode"] = rc
    parsed["stderr"] = err.strip()
    parsed["command"] = " ".join(args)
    parsed["text"] = out
    if rc != 0:
        raise HarnessError(
            f"diskspd failed (exit {rc}): {err.strip() or out[-2000:]}")
    if "Total IO" not in parsed["sections"]:
        raise HarnessError(f"diskspd produced no totals:\n{out[-4000:]}")
    return parsed


# ----------------------------------------------------------------------
# Measurements
# ----------------------------------------------------------------------

def target_delta(delta: dict, target_id: int) -> dict:
    totals = {"reads": 0, "writes": 0, "readbytes": 0, "writebytes": 0}
    for adapter in delta["adapters"]:
        for target in adapter["targets"]:
            if int(target["target"]) == target_id:
                for field in totals:
                    totals[field] += int(target[field])
    return totals


def per_disk_checks(cfg: Config, disks: list[Disk],
                    mapping: dict[str, dict], result: dict,
                    delta: dict) -> list[dict]:
    """Check each disk's SCSI target row against its diskspd per-drive row.

    Absolute totals differ a little: with several disks diskspd's worker
    threads do not all start their measurement at the same instant, so the
    snapshot window covers a few percent more I/O than diskspd reports,
    especially when the backend is slow. What must match is the attribution:
    every disk's share of the telemetry I/O has to equal its share of what
    diskspd measured, and its telemetry/reported ratio has to be near 1.
    Every I/O is one cfg.block_size request, so the byte total also has to
    track the I/O count.
    """
    block = human_bytes(cfg.block_size)
    observed = []
    for disk in disks:
        drive = mapping[disk.serial]["number"]
        reported = (result["per_drive"]["Total IO"].get(drive) or
                    {"ios": 0, "bytes": 0})
        target = target_delta(delta, disk.index)
        target_ios = target["reads"] + target["writes"]
        target_bytes = target["readbytes"] + target["writebytes"]
        observed.append({"disk": disk, "drive": drive, "reported": reported,
                         "ios": target_ios, "bytes": target_bytes})

    total_reported = sum(item["reported"]["ios"] for item in observed)
    total_telemetry = sum(item["ios"] for item in observed)
    checks = []
    for item in observed:
        reported = item["reported"]
        ios = item["ios"]
        bytes_ = item["bytes"]
        ios_diff = ios - reported["ios"]
        bytes_diff = bytes_ - reported["bytes"]
        ratio = ios / reported["ios"] if reported["ios"] else 0.0
        share_reported = (reported["ios"] / total_reported
                          if total_reported else 0.0)
        share_telemetry = ios / total_telemetry if total_telemetry else 0.0
        # The share check is the attribution test. The ratio bounds only
        # reject gross over/under-counting: diskspd's thread-start skew adds
        # a roughly fixed amount of I/O to the snapshot window, which is a
        # large fraction when the measured I/O per disk is small and slow.
        ok = (ios >= reported["ios"] * 0.99 and
              ios_diff <= max(2000, int(reported["ios"] * 0.10)) and
              abs(share_telemetry - share_reported) <= 0.01 and
              abs(bytes_diff - ios_diff * block) <= 4 * block)
        checks.append({
            "check": (f"target {item['disk'].index} == "
                      f"PhysicalDrive{item['drive']} "
                      f"({item['disk'].serial})"),
            "ok": bool(ok),
            "detail": (f"diskspd {reported['ios']}, telemetry {ios}, "
                       f"ratio {ratio:.4f}, share "
                       f"{share_telemetry:.4f} vs {share_reported:.4f}, "
                       f"excess {ios_diff}/{bytes_diff}"),
        })
    return checks


def validate_multidisk(cfg: Config, qga: Qga, disks: list[Disk],
                       mapping: dict[str, dict]) -> dict:
    """One short warmup-free run over every disk, to check that each disk's
    SCSI target row matches diskspd's per-drive row. The A/B runs cannot be
    used for this: their diskspd -W warmup is inside the snapshot window but
    outside diskspd's reported totals."""
    set_telemetry(qga, True)
    before = snapshot(qga)
    run = run_diskspd(
        cfg, qga, [mapping[d.serial]["number"] for d in disks],
        duration=10, warmup=0, random_io=True)
    after = snapshot(qga)
    delta = deltas(before, after)
    return {"kind": "multi-disk", "diskspd": run,
            "checks": per_disk_checks(cfg, disks, mapping, run, delta),
            "telemetry_total": {
                "reads": sum_adapters(delta, "reads"),
                "writes": sum_adapters(delta, "writes"),
                "readbytes": sum_adapters(delta, "readbytes"),
                "writebytes": sum_adapters(delta, "writebytes"),
            }}


def measure_run(cfg: Config, qga: Qga, disks: list[Disk],
                mapping: dict[str, dict], enabled: bool,
                label: str) -> dict:
    set_telemetry(qga, enabled)
    before = snapshot(qga)
    result = run_diskspd(
        cfg, qga, [mapping[d.serial]["number"] for d in disks],
        duration=cfg.duration, warmup=cfg.warmup, random_io=True)
    after = snapshot(qga)
    delta = deltas(before, after)
    result.update({
        "label": label,
        "telemetry_enabled": enabled,
        "telemetry_delta": delta,
        "telemetry_zero": delta_is_zero(delta),
    })
    totals = result["sections"]["Total IO"]
    log(f"{label}: {totals['iops']:.0f} IOPS, {totals['mib_s']:.1f} MiB/s, "
        f"avg {totals['avg_lat_ms']:.3f} ms"
        + (" (telemetry counters frozen)" if not enabled else ""))
    if not enabled and not result["telemetry_zero"]:
        log("WARNING: telemetry counters moved while telemetry was disabled")
    return result


def validate_workload(cfg: Config, qga: Qga, disk: Disk,
                      mapping: dict[str, dict], kind: str) -> dict:
    """A known single-disk pass, compared counter-for-counter with diskspd."""
    number = mapping[disk.serial]["number"]
    set_telemetry(qga, True)
    before = snapshot(qga)
    if kind == "write":
        run = run_diskspd(cfg, qga, [number], duration=10, warmup=0,
                          random_io=False, write_percent=100,
                          block_size="64K", threads=1, queue_depth=8)
    else:
        run = run_diskspd(cfg, qga, [number], duration=10, warmup=0,
                          random_io=False, write_percent=0,
                          block_size="64K", threads=1, queue_depth=8)
    after = snapshot(qga)
    delta = deltas(before, after)

    wanted = "Write IO" if kind == "write" else "Read IO"
    section = run["sections"].get(wanted) or {"ios": 0, "bytes": 0}
    fields = ("writes", "writebytes") if kind == "write" else \
             ("reads", "readbytes")
    block = 64 * 1024  # the validation runs use -b64K
    counters = {
        "ios": sum_adapters(delta, fields[0]),
        "bytes": sum_adapters(delta, fields[1]),
        "target_ios": sum_targets(delta, fields[0]),
        "target_bytes": sum_targets(delta, fields[1]),
        "completions": sum_adapters(delta, "completions"),
        "status_total": status_total(delta),
        "status_success": status_named(delta, "SUCCESS"),
        "io_type_sum": sum(sum_adapters(delta, field) for field in
                           ("reads", "writes", "flushes", "unmaps", "other")),
        "inflight": sum(int(q.get("inflight", 0))
                        for a in delta["adapters"]
                        for q in a["queues"]),
    }
    # Which target IDs saw the I/O. A background request on another disk
    # must not fail this test, so only a meaningful count on another target
    # is treated as misattribution.
    activity: dict[int, int] = {}
    for adapter in delta["adapters"]:
        for target in adapter["targets"]:
            count = int(target["reads"]) + int(target["writes"])
            if count:
                target_id = int(target["target"])
                activity[target_id] = activity.get(target_id, 0) + count
    # The snapshots bracket the whole diskspd process, while diskspd reports
    # only its measured window, so a few setup/teardown I/Os can appear in
    # the telemetry delta that diskspd does not count. Allow a small absolute
    # and 0.1% slack, and require the byte excess to match the I/O excess.
    ios_diff = counters["ios"] - section["ios"]
    bytes_diff = counters["bytes"] - section["bytes"]
    ios_slack = max(64, int(section["ios"] * 0.001))
    checks = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    check(f"{kind}: telemetry {fields[0]} covers diskspd's I/Os",
          0 <= ios_diff <= ios_slack,
          f"diskspd {section['ios']}, telemetry {counters['ios']}, "
          f"excess {ios_diff} (slack {ios_slack})")
    check(f"{kind}: telemetry {fields[1]} covers diskspd's bytes",
          bytes_diff >= 0 and
          abs(bytes_diff - ios_diff * block) <= 4 * block,
          f"diskspd {section['bytes']}, telemetry {counters['bytes']}, "
          f"excess {bytes_diff}, expected about {ios_diff * block} for "
          f"{ios_diff} extra {block}-byte I/Os")
    check(f"{kind}: per-target sum == adapter total",
          counters["target_ios"] == counters["ios"]
          and counters["target_bytes"] == counters["bytes"],
          f"targets {counters['target_ios']}/{counters['target_bytes']} vs "
          f"total {counters['ios']}/{counters['bytes']}")
    check(f"{kind}: queue sum == reported total",
          sum_queues(delta, fields[0]) == counters["ios"],
          f"queues {sum_queues(delta, fields[0])} vs total {counters['ios']}")
    check(f"{kind}: status histogram == completions",
          counters["status_total"] == counters["completions"],
          f"status {counters['status_total']} vs completions "
          f"{counters['completions']}")
    check(f"{kind}: I/O-type counters == status histogram",
          counters["io_type_sum"] == counters["status_total"],
          f"read+write+flush+unmap+other {counters['io_type_sum']} vs status "
          f"{counters['status_total']}")
    check(f"{kind}: all completions SUCCESS",
          counters["status_success"] == counters["completions"],
          f"SUCCESS {counters['status_success']} vs completions "
          f"{counters['completions']}")
    check(f"{kind}: no I/O left in flight",
          counters["inflight"] == 0,
          f"in flight {counters['inflight']}")
    expected_target = disk.index
    expected_ios = activity.get(expected_target, 0)
    background = sorted((target_id, count) for target_id, count
                        in activity.items()
                        if target_id != expected_target and
                        count > max(8, ios_slack // 10))
    check(f"{kind}: attributed to SCSI target {expected_target}",
          abs(expected_ios - counters["ios"]) <= 8 and not background,
          f"target {expected_target} counted {expected_ios} of "
          f"{counters['ios']} adapter I/Os; other targets {background}")
    if counters["completions"]:
        telemetry_avg_us = (sum_adapters(delta, "latencysumus") /
                            counters["completions"])
        diskspd_avg_us = section.get("avg_lat_ms", 0.0) * 1000.0
        low = diskspd_avg_us * 0.25
        high = diskspd_avg_us * 4.0 + 500.0
        check(f"{kind}: average latency is in the same range",
              low <= telemetry_avg_us <= high,
              f"diskspd {diskspd_avg_us:.0f}us vs telemetry "
              f"{telemetry_avg_us:.0f}us")
    return {"kind": kind, "disk": disk.serial, "drive": number,
            "diskspd": run, "telemetry": counters, "checks": checks}


def median(values: list) -> Optional[float]:
    return statistics.median(values) if values else None


def summarize(results: list[dict]) -> dict:
    def row(run: dict) -> dict:
        totals = run["sections"]["Total IO"]
        return {
            "iops": totals["iops"],
            "mib_s": totals["mib_s"],
            "avg_lat_ms": totals["avg_lat_ms"],
            "p99_ms": run["percentiles"].get(99),
            "cpu_usage": (run.get("cpu") or {}).get("usage"),
            "telemetry_zero": run["telemetry_zero"],
        }

    by_mode: dict[str, list[dict]] = {"on": [], "off": []}
    for run in results:
        by_mode["on" if run["telemetry_enabled"] else "off"].append(row(run))
    summary = {}
    for mode, rows in by_mode.items():
        summary[mode] = {
            "runs": rows,
            "iops": median([r["iops"] for r in rows]),
            "mib_s": median([r["mib_s"] for r in rows]),
            "avg_lat_ms": median([r["avg_lat_ms"] for r in rows]),
            "p99_ms": median([r["p99_ms"] for r in rows
                              if r["p99_ms"] is not None]),
            "cpu_usage": median([r["cpu_usage"] for r in rows
                                 if r["cpu_usage"] is not None]),
        }
    on = summary["on"]
    off = summary["off"]
    if on["iops"] and off["iops"]:
        summary["overhead"] = {
            "iops_percent": (off["iops"] - on["iops"]) / off["iops"] * 100.0,
            "mib_s_percent": ((off["mib_s"] - on["mib_s"]) / off["mib_s"] * 100.0
                              if off["mib_s"] else None),
            "avg_lat_percent": ((on["avg_lat_ms"] - off["avg_lat_ms"]) /
                                off["avg_lat_ms"] * 100.0
                                if off["avg_lat_ms"] else None),
            "cpu_points": ((on["cpu_usage"] - off["cpu_usage"])
                           if on["cpu_usage"] is not None
                           and off["cpu_usage"] is not None else None),
        }
    # Paired per-round differences make the run-to-run noise visible: the
    # medians alone cannot say whether a small difference is real.
    rounds: dict[int, dict] = {}
    for run in results:
        match = re.match(r"round(\d+)-(on|off)", run["label"])
        if match:
            rounds.setdefault(int(match.group(1)), {})[match.group(2)] = \
                run["sections"]["Total IO"]
    paired = []
    for index in sorted(rounds):
        pair = rounds[index]
        if "on" in pair and "off" in pair and pair["off"]["iops"]:
            paired.append((pair["off"]["iops"] - pair["on"]["iops"]) /
                          pair["off"]["iops"] * 100.0)
    if len(paired) >= 2:
        summary["paired_iops_percent"] = {
            "mean": statistics.fmean(paired),
            "stdev": statistics.stdev(paired),
            "values": paired,
        }
    return summary


def print_summary(summary: dict, validations: list[dict],
                  off_zero: bool) -> None:
    print()
    print("A/B results (medians; positive overhead = telemetry costs)")
    print(f"  {'mode':4} {'IOPS':>10} {'MiB/s':>9} {'avg ms':>8} "
          f"{'p99 ms':>8} {'CPU%':>6}")
    for mode in ("off", "on"):
        s = summary[mode]
        print(f"  {mode:4} {s['iops']:10.0f} {s['mib_s']:9.1f} "
              f"{s['avg_lat_ms']:8.3f} "
              f"{(s['p99_ms'] if s['p99_ms'] is not None else 0):8.3f} "
              f"{(s['cpu_usage'] if s['cpu_usage'] is not None else 0):6.1f}")
    overhead = summary.get("overhead") or {}
    if overhead:
        cpu_points = overhead.get("cpu_points")
        cpu_text = (f"{cpu_points:+.2f} CPU points"
                    if cpu_points is not None else "CPU n/a")
        latency = overhead.get("avg_lat_percent")
        latency_text = (f"{latency:+.2f}% average latency"
                        if latency is not None else "latency n/a")
        print(f"  telemetry cost: {overhead['iops_percent']:+.2f}% IOPS, "
              f"{latency_text}, {cpu_text}")
    paired = summary.get("paired_iops_percent")
    if paired:
        print(f"  paired on-vs-off IOPS difference: {paired['mean']:+.2f}% "
              f"mean, {paired['stdev']:.2f}% stdev over "
              f"{len(paired['values'])} rounds")
    print(f"  counters frozen on every disabled run: "
          f"{'yes' if off_zero else 'NO'}")
    print()
    print("Telemetry counter validation")
    for validation in validations:
        if "disk" in validation:
            print(f"  {validation['kind']} on {validation['disk']} "
                  f"(PhysicalDrive{validation['drive']})")
        else:
            print(f"  {validation['kind']}")
        for check in validation["checks"]:
            print(f"    {'PASS' if check['ok'] else 'FAIL'}  "
                  f"{check['check']}: {check['detail']}")
    print()


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def parse_args(argv: Optional[list] = None) -> Config:
    parser = argparse.ArgumentParser(
        description="Measure vioscsi telemetry overhead and validate its "
                    "counters against diskspd.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--backend", choices=("raw", "null"), default="raw",
                        help="raw: preallocated raw files; "
                             "null: QEMU null-co, to isolate driver CPU cost")
    parser.add_argument("--disks", type=int, default=8,
                        help=f"vioscsi data disks, each on its own SCSI "
                             f"target (1..{MAX_DISKS})")
    parser.add_argument("--disk-size", default="4G",
                        help="size of each data disk")
    parser.add_argument("--cpus", type=int, default=8,
                        help="guest vCPUs; also the virtio-scsi queue count")
    parser.add_argument("--ram", default="8G", help="guest memory")
    parser.add_argument("--rounds", type=int, default=3,
                        help="measured on/off pairs")
    parser.add_argument("--duration", type=int, default=60,
                        help="measured seconds per diskspd run")
    parser.add_argument("--warmup", type=int, default=10,
                        help="diskspd warmup seconds per run")
    parser.add_argument("--threads", type=int, default=1,
                        help="diskspd threads per target (total threads = "
                             "threads * disks; each thread uses "
                             "--queue-depth outstanding I/Os)")
    parser.add_argument("--queue-depth", type=int, default=32,
                        help="per-thread diskspd queue depth")
    parser.add_argument("--write-percent", type=int, default=30,
                        help="write percentage for the A/B workload")
    parser.add_argument("--block-size", default="4K",
                        help="block size for the A/B workload")
    parser.add_argument("--seed", type=int, default=20261203,
                        help="diskspd random seed, identical across runs")
    parser.add_argument("--qemu", default=DEFAULT_QEMU,
                        help="installed QEMU binary")
    parser.add_argument("--qemu-img", default=DEFAULT_QEMU_IMG)
    parser.add_argument("--golden", type=Path, default=GOLDEN_BOOT,
                        help="golden boot.qcow2 (read-only backing file)")
    parser.add_argument("--golden-vars", type=Path, default=GOLDEN_VARS)
    parser.add_argument("--golden-tpm-dir", type=Path,
                        default=GOLDEN_TPM_DIR)
    parser.add_argument("--ovmf-code", type=Path, default=OVMF_CODE)
    parser.add_argument("--telemetry-script", type=Path,
                        default=DEFAULT_TELEMETRY_SCRIPT)
    parser.add_argument("--diskspd", type=Path, default=DEFAULT_DISKSPD)
    parser.add_argument("--run-dir", type=Path, default=None)
    parser.add_argument("--boot-timeout", type=float, default=300.0)
    parser.add_argument("--keep-vm", action="store_true",
                        help="keep the overlay, data disks and TPM copy")
    parser.add_argument("--boot-only", action="store_true",
                        help="boot, check the driver and telemetry, then stop")
    parser.add_argument("--aio", choices=("threads", "io_uring", "native"),
                        default="threads",
                        help="QEMU AIO mode for the raw data drives")
    parser.add_argument("--cache",
                        choices=("none", "writeback", "unsafe", "directsync",
                                 "writethrough"),
                        default="none",
                        help="QEMU cache mode for the raw data drives "
                             "(raw backend only; non-none modes make the "
                             "host fio baseline not comparable)")
    parser.add_argument("--iothread", type=int, default=0, metavar="N",
                        help="create N iothreads; 1 attaches it to the "
                             "controller, more can be used with --iothread-vq")
    parser.add_argument("--iothread-vq", action="store_true",
                        help="map the request virtqueues across the N "
                             "iothreads round-robin (requires --iothread N)")
    parser.add_argument("--scsi-model",
                        choices=("virtio-scsi-pci", "virtio-scsi",
                                 "virtio-scsi-pci-non-transitional"),
                        default="virtio-scsi-pci",
                        help="virtio-scsi controller device model; "
                             "virtio-scsi is a QEMU alias for virtio-scsi-pci")
    parser.add_argument("--host-baseline", action="store_true",
                        help="run fio on the raw files before boot and record "
                             "the host-side result (raw backend only)")
    parser.add_argument("--host-fio-engine",
                        choices=("libaio", "io_uring", "psync"),
                        default="libaio",
                        help="fio ioengine for --host-baseline; libaio is "
                             "the conventional O_DIRECT comparison")
    parser.add_argument("--prefill-raw", action="store_true",
                        help="write the raw data files before use; without "
                             "this, fallocate leaves unwritten extents that "
                             "read as zero without I/O")
    parser.add_argument("--no-diskspd-write-through", action="store_false",
                        dest="diskspd_write_through",
                        help="do not pass -Sh to diskspd, so the guest write "
                             "cache is enabled and writes are not forced "
                             "through to the device")
    parser.add_argument("--raw-device", metavar="PATH",
                        help="expose this block device as the single data "
                             "disk instead of creating files under the run "
                             "directory (requires --backend raw --disks 1); "
                             "its contents are destroyed")
    parser.add_argument("--data-model", choices=("scsi", "blk"),
                        default="scsi",
                        help="attach data disks through virtio-scsi "
                             "(vioscsi) or virtio-blk (viostor)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the QEMU command line and exit")
    args = parser.parse_args(argv)

    if not 1 <= args.disks <= MAX_DISKS:
        parser.error(f"--disks must be between 1 and {MAX_DISKS}")
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if not 0 <= args.write_percent <= 100:
        parser.error("--write-percent must be between 0 and 100")
    if args.iothread < 0:
        parser.error("--iothread must be 0 or more")
    if args.iothread_vq and args.iothread < 1:
        parser.error("--iothread-vq requires --iothread N with N >= 1")
    if args.iothread > args.cpus:
        # Not fatal: one iothread per queue that does not exist is wasted,
        # not wrong.
        print(f"warning: --iothread {args.iothread} exceeds --cpus "
              f"{args.cpus}; extra iothreads will have no queues",
              file=sys.stderr)
    if args.host_baseline and args.backend != "raw":
        parser.error("--host-baseline requires --backend raw")
    if args.host_baseline and args.cache != "none":
        parser.error("--host-baseline is only comparable with --cache none; "
                     "other cache modes run the guest through the host page "
                     "cache while the fio baseline stays direct I/O")
    if args.host_fio_engine not in ("libaio", "io_uring", "psync"):
        parser.error("--host-fio-engine must be libaio, io_uring or psync")
    if args.raw_device is not None:
        if args.backend != "raw":
            parser.error("--raw-device requires --backend raw")
        if args.disks != 1:
            parser.error("--raw-device requires --disks 1")
        device = Path(args.raw_device)
        if not device.exists() or not device.is_block_device():
            parser.error(f"--raw-device is not a block device: {device}")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = args.run_dir or (
        HOME / "VirtualMachines" / "qemu" / "vioscsi-perf" /
        f"{stamp}-{args.backend}")
    return Config(
        qemu=args.qemu, qemu_img=args.qemu_img,
        golden_boot=args.golden, golden_vars=args.golden_vars,
        ovmf_code=args.ovmf_code, golden_tpm_dir=args.golden_tpm_dir,
        telemetry_script=args.telemetry_script, diskspd=args.diskspd,
        run_dir=run_dir, backend=args.backend, disks=args.disks,
        disk_size=human_bytes(args.disk_size), cpus=args.cpus, ram=args.ram,
        rounds=args.rounds, duration=args.duration, warmup=args.warmup,
        threads=args.threads, queue_depth=args.queue_depth,
        write_percent=args.write_percent, block_size=args.block_size,
        seed=args.seed, boot_timeout=args.boot_timeout,
        keep_vm=args.keep_vm, boot_only=args.boot_only, dry_run=args.dry_run,
        aio=args.aio, cache=args.cache,
        iothread=args.iothread, iothread_vq=args.iothread_vq,
        scsi_model=args.scsi_model, host_baseline=args.host_baseline,
        host_fio_engine=args.host_fio_engine,
        prefill_raw=args.prefill_raw,
        diskspd_write_through=args.diskspd_write_through,
        raw_device=args.raw_device, data_model=args.data_model)


def check_inputs(cfg: Config, require_telemetry: bool = True) -> None:
    required = [(cfg.qemu, "QEMU"), (cfg.qemu_img, "qemu-img"),
                (cfg.golden_boot, "golden boot image"),
                (cfg.diskspd, "diskspd.exe")]
    if require_telemetry:
        required.append((cfg.telemetry_script, "telemetry script"))
    for path, what in required:
        if not Path(path).exists():
            raise HarnessError(f"{what} not found: {path}")
    if cfg.host_baseline and not Path(DEFAULT_FIO).exists():
        raise HarnessError(
            f"fio not found: {DEFAULT_FIO}; it is required for "
            f"--host-baseline")
    if not cfg.golden_tpm_dir.is_dir():
        raise HarnessError(f"golden TPM state not found: {cfg.golden_tpm_dir}")
    if not Path("/dev/kvm").exists():
        raise HarnessError("/dev/kvm is missing")


def main(argv: Optional[list] = None) -> int:
    cfg = parse_args(argv)
    check_inputs(cfg)
    argv_qemu = build_qemu_argv(cfg)
    if cfg.dry_run:
        print(shlex.join(argv_qemu))
        return 0

    log(f"run directory: {cfg.run_dir}")
    log(f"backend: {cfg.backend}, {cfg.disks} disks, "
        f"{cfg.cpus} vCPUs, {cfg.rounds} on/off rounds")
    disks: list[Disk] = []
    swtpm: Optional[subprocess.Popen] = None
    proc: Optional[subprocess.Popen] = None
    qga: Optional[Qga] = None
    results: dict[str, Any] = {
        "config": {k: (str(v) if isinstance(v, Path) else v)
                   for k, v in dataclasses.asdict(cfg).items()},
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "qemu_argv": argv_qemu,
        "measurements": [],
        "validations": [],
    }
    try:
        disks = prepare_run_dir(cfg)
        # Host fio runs on the raw files before QEMU opens them; the two
        # must never share the files at the same time.
        if cfg.host_baseline:
            results["host_baseline"] = run_host_baseline(cfg)
        swtpm = start_swtpm(cfg)
        proc, qga = start_vm(cfg)
        log("guest agent is up; waiting for the disks")
        mapping = guest_map_disks(qga, disks)
        log("guest disk map: " + ", ".join(
            f"{s}=PhysicalDrive{v['number']}"
            for s, v in sorted(mapping.items())))
        results["disks"] = mapping

        qga.put_file(cfg.telemetry_script, GUEST_TELEMETRY_SCRIPT)
        qga.put_file(cfg.diskspd, GUEST_DISKSPD)
        log("uploaded diskspd and the telemetry script")

        base = snapshot(qga)
        adapters = base.get("adapters") or []
        if not adapters:
            detail = (base.get("_stderr") or "").strip()
            raise HarnessError(
                "no VioScsiTelemetryGuid adapter answered; is this golden "
                "image running a vioscsi build with telemetry?"
                + (f"\n{detail[:2000]}" if detail else ""))
        log("telemetry adapter(s): " + ", ".join(
            f"{a['source']} v{a['version']} queues={a['queuecount']}"
            for a in adapters))
        results["telemetry_base"] = {
            "adapters": [{"source": a["source"], "version": a["version"],
                          "queuecount": a["queuecount"]}
                         for a in adapters]}

        if cfg.boot_only:
            log("--boot-only: boot, driver and telemetry checks passed")
            return 0

        log("preflight workload")
        run_diskspd(cfg, qga, [mapping[d.serial]["number"] for d in disks],
                    duration=3, warmup=0, random_io=True)

        validations = []
        for kind in ("write", "read"):
            log(f"validation: sequential {kind} on {disks[0].serial}")
            validation = validate_workload(cfg, qga, disks[0], mapping, kind)
            validations.append(validation)
            results["validations"].append(validation)
            for check in validation["checks"]:
                if not check["ok"]:
                    log(f"  VALIDATION FAIL: {check['check']} "
                        f"({check['detail']})")

        log(f"validation: multi-disk target attribution on {len(disks)} disks")
        multidisk = validate_multidisk(cfg, qga, disks, mapping)
        validations.append(multidisk)
        results["validations"].append(multidisk)
        for check in multidisk["checks"]:
            if not check["ok"]:
                log(f"  VALIDATION FAIL: {check['check']} "
                    f"({check['detail']})")

        # One untimed pass per mode so neither mode pays a first-run cost.
        for enabled in (True, False):
            log(f"warmup pass, telemetry {'on' if enabled else 'off'}")
            measure_run(cfg, qga, disks, mapping, enabled,
                        f"warmup-{'on' if enabled else 'off'}")

        measurements = []
        for round_index in range(cfg.rounds):
            order = (True, False) if round_index % 2 == 0 else (False, True)
            for enabled in order:
                label = f"round{round_index + 1}-{'on' if enabled else 'off'}"
                measurement = measure_run(cfg, qga, disks, mapping,
                                          enabled, label)
                measurements.append(measurement)
                results["measurements"].append(measurement)

        summary = summarize(measurements)
        results["summary"] = summary
        off_zero = all(run["telemetry_zero"]
                       for run in measurements if not run["telemetry_enabled"])
        results["disabled_runs_frozen"] = off_zero
        results["checks_ok"] = (
            off_zero and
            all(check["ok"] for validation in validations
                for check in validation["checks"]))
        print_summary(summary, validations, off_zero)
        return 0 if results["checks_ok"] else 1
    finally:
        if not cfg.dry_run:
            if proc is not None:
                log("shutting the guest down")
                stop_vm(cfg, proc, qga)
            if swtpm is not None and swtpm.poll() is None:
                swtpm.terminate()
                try:
                    swtpm.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    swtpm.kill()
            results["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            Path(cfg.run_dir).mkdir(parents=True, exist_ok=True)
            output = Path(cfg.run_dir) / "results.json"
            output.write_text(json.dumps(results, indent=2))
            log(f"results: {output}")
            cleanup_run_dir(cfg)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
