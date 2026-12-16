#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
#
# Compare QEMU block/virtio-scsi configurations for the same vioscsi guest
# workload, and report where the guest-to-host performance gap comes from.
#
# The harness in vioscsi_telemetry_perf.py answers "what does telemetry
# cost?". This tool answers "why is the guest slower than the host?" by
# running the same random 4K diskspd mix under a few QEMU configurations,
# measuring a host fio baseline on the identical raw files, and sampling the
# host side while each guest run is in progress:
#
#   * QMP query-blockstats gives the host block-layer ops/s and latency for
#     the blk<N> backend nodes, so guest and host I/O can be compared
#     directly.
#   * /proc/<pid>/task/*/stat gives per-thread CPU time, which separates the
#     QEMU main loop from iothread and vCPU threads.
#   * vioscsi telemetry v3 splits each completion into submit->kick,
#     kick->used (the device phase: QEMU plus host) and used->complete.
#
# Telemetry is optional. A v1 driver has no phase counters, and a v2 driver
# is deliberately rejected by the parser because its layout is unknown. In
# either case the performance matrix still runs and the phase columns stay
# empty.
#
# Every configuration gets a fresh run directory, raw files and qcow2
# overlay. Host fio runs on the raw files before QEMU opens them; the two
# never run at the same time.
#
# Usage:
#   Tools/perf/vioscsi_perf_diagnose.py --dry-run
#   Tools/perf/vioscsi_perf_diagnose.py --configs baseline,iothread
#   Tools/perf/vioscsi_perf_diagnose.py --duration 20 --rounds 3
#   Tools/perf/vioscsi_perf_diagnose.py --backend null --no-host-baseline
#
# Prerequisites are the same as the telemetry harness: the golden Windows
# image with qemu-guest-agent and the vioscsi driver, its TPM state, diskspd,
# /dev/kvm and, for the host baseline, /usr/bin/fio.

import argparse
import dataclasses
import json
import shlex
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

import vioscsi_telemetry_perf as base

SAMPLE_INTERVAL_S = 1.0
DEFAULT_CONFIGS = ("baseline,io-uring,aio-native,iothread,"
                   "iothread-vq-4,iothread-vq-8")

# Heuristics for the interpretation section. They are deliberately broad:
# the point is to point at a likely bottleneck, not to prove one.
MAIN_LOOP_CORES_RANGE = (0.80, 1.25)
IOTHREAD_RECOVERY_FACTOR = 1.10
HOST_IDLE_OPS_FRACTION = 0.50
HOST_IDLE_MAX_CORES = 1.00
DEVICE_MATCH_RANGE = (0.50, 2.00)
DEVICE_SMALL_LATENCY_FRACTION = 0.50


@dataclasses.dataclass(frozen=True)
class QemuConfig:
    aio: str = "threads"
    iothread: int = 0
    iothread_vq: bool = False
    scsi_model: str = "virtio-scsi-pci"


# The configuration matrix. Names are fixed; unknown names are rejected so a
# typo cannot silently measure the baseline again.
QEMU_CONFIGS = {
    "baseline": QemuConfig(),
    "io-uring": QemuConfig(aio="io_uring"),
    "aio-native": QemuConfig(aio="native"),
    "iothread": QemuConfig(aio="io_uring", iothread=1),
    "iothread-vq-2": QemuConfig(aio="io_uring", iothread=2, iothread_vq=True),
    "iothread-vq-4": QemuConfig(aio="io_uring", iothread=4, iothread_vq=True),
    "iothread-vq-8": QemuConfig(aio="io_uring", iothread=8, iothread_vq=True),
    "iothread-vq-16": QemuConfig(aio="io_uring", iothread=16, iothread_vq=True),
    # QEMU reports "virtio-scsi" as an alias of virtio-scsi-pci, so that name
    # would measure the same device as io-uring. The non-transitional PCI
    # model is a distinct controller.
    "virtio-scsi-modern": QemuConfig(
        aio="io_uring", scsi_model="virtio-scsi-pci-non-transitional"),
}


def parse_args(argv: Optional[list] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare QEMU virtio-scsi/AIO configurations against a "
                    "host fio baseline and report where the guest I/O gap is.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--configs", default=DEFAULT_CONFIGS,
                        help="comma-separated configuration names; valid: "
                             + ", ".join(QEMU_CONFIGS))
    parser.add_argument("--duration", type=int, default=20,
                        help="measured seconds per guest run")
    parser.add_argument("--warmup", type=int, default=5,
                        help="warmup seconds per guest run")
    parser.add_argument("--disks", type=int, default=8)
    parser.add_argument("--disk-size", default="4G",
                        help="size of each data file; for --raw-device, the "
                             "host fio extent size")
    parser.add_argument("--cpus", type=int, default=8,
                        help="guest vCPUs; also the virtio-scsi queue count")
    parser.add_argument("--queue-depth", type=int, default=32,
                        help="diskspd per-thread queue depth")
    parser.add_argument("--write-percent", type=int, default=30,
                        help="write percentage for the random 4K mix")
    parser.add_argument("--block-size", default="4K")
    parser.add_argument("--rounds", type=int, default=1,
                        help="repeat each config; the table reports medians")
    parser.add_argument("--host-fio-engine",
                        choices=("libaio", "io_uring", "psync"),
                        default="libaio",
                        help="fio ioengine for the host baseline; libaio is "
                             "the conventional O_DIRECT comparison")
    parser.add_argument("--prefill-raw", action=argparse.BooleanOptionalAction,
                        default=True,
                        help="write fresh raw files before use; without this, "
                             "unwritten extents read as zero without I/O and "
                             "inflate the baseline")
    parser.add_argument("--raw-device", metavar="PATH",
                        help="expose this block device as the single data "
                             "disk instead of creating files under the run "
                             "directory; its contents are destroyed")
    parser.add_argument("--data-model", choices=("scsi", "blk"),
                        default="scsi",
                        help="attach data disks through virtio-scsi "
                             "(vioscsi) or virtio-blk (viostor)")
    parser.add_argument("--no-diskspd-write-through", action="store_false",
                        dest="diskspd_write_through",
                        help="omit diskspd -Sh; the guest write cache stays "
                             "enabled and writes are not forced through to "
                             "the device, matching a host fio run without "
                             "O_SYNC")
    parser.add_argument("--host-baseline", action=argparse.BooleanOptionalAction,
                        default=None,
                        help="run fio on the raw files before boot; default "
                             "on for the raw backend, unavailable for null")
    parser.add_argument("--backend", choices=("raw", "null"), default="raw")
    parser.add_argument("--cache",
                        choices=("none", "writeback", "unsafe", "directsync",
                                 "writethrough"),
                        default="none",
                        help="QEMU cache mode for the raw data drives; "
                             "non-none modes disable the host fio baseline "
                             "(not comparable through the page cache)")
    parser.add_argument("--keep-vm", action="store_true",
                        help="keep overlays, data disks and TPM copies")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the QEMU and fio commands and exit")
    parser.add_argument("--json-out", type=Path, default=None,
                        help="report path (default <run-dir>/diagnose.json)")
    # Paths mirror the telemetry harness's own options.
    parser.add_argument("--qemu", default=base.DEFAULT_QEMU)
    parser.add_argument("--qemu-img", default=base.DEFAULT_QEMU_IMG)
    parser.add_argument("--golden", type=Path, default=base.GOLDEN_BOOT)
    parser.add_argument("--golden-vars", type=Path, default=base.GOLDEN_VARS)
    parser.add_argument("--golden-tpm-dir", type=Path,
                        default=base.GOLDEN_TPM_DIR)
    parser.add_argument("--ovmf-code", type=Path, default=base.OVMF_CODE)
    parser.add_argument("--telemetry-script", type=Path,
                        default=base.DEFAULT_TELEMETRY_SCRIPT)
    parser.add_argument("--diskspd", type=Path, default=base.DEFAULT_DISKSPD)
    parser.add_argument("--run-dir", type=Path, default=None,
                        help="top-level directory for all runs")
    parser.add_argument("--boot-timeout", type=float, default=300.0)
    args = parser.parse_args(argv)

    if args.duration < 1:
        parser.error("--duration must be at least 1")
    if args.warmup < 0:
        parser.error("--warmup must be 0 or more")
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if not 1 <= args.disks <= base.MAX_DISKS:
        parser.error(f"--disks must be between 1 and {base.MAX_DISKS}")
    if args.cpus < 1:
        parser.error("--cpus must be at least 1")
    if args.queue_depth < 1:
        parser.error("--queue-depth must be at least 1")
    if not 0 <= args.write_percent <= 100:
        parser.error("--write-percent must be between 0 and 100")
    if args.host_baseline and args.backend != "raw":
        parser.error("--host-baseline requires --backend raw")
    return args


def select_configs(text: str) -> list[tuple[str, QemuConfig]]:
    names = [name.strip() for name in text.split(",") if name.strip()]
    if not names:
        raise base.HarnessError("--configs named no configurations")
    selected = []
    seen = set()
    for name in names:
        if name not in QEMU_CONFIGS:
            raise base.HarnessError(
                f"unknown configuration {name!r}; valid names: "
                + ", ".join(QEMU_CONFIGS))
        if name in seen:
            continue
        seen.add(name)
        selected.append((name, QEMU_CONFIGS[name]))
    return selected


def build_base_argv(args: argparse.Namespace) -> list:
    """Build the telemetry harness's own argv, so its parser does the work.

    parse_args() then gives a Config carrying the shared paths and workload
    defaults; dataclasses.replace() applies one matrix entry per run.
    """
    argv = [
        "--backend", args.backend,
        "--disks", str(args.disks),
        "--cpus", str(args.cpus),
        "--queue-depth", str(args.queue_depth),
        "--write-percent", str(args.write_percent),
        "--block-size", args.block_size,
        "--disk-size", args.disk_size,
        "--duration", str(args.duration),
        "--warmup", str(args.warmup),
        "--rounds", "1",
        "--host-fio-engine", args.host_fio_engine,
        "--qemu", str(args.qemu),
        "--qemu-img", str(args.qemu_img),
        "--golden", str(args.golden),
        "--golden-vars", str(args.golden_vars),
        "--golden-tpm-dir", str(args.golden_tpm_dir),
        "--ovmf-code", str(args.ovmf_code),
        "--telemetry-script", str(args.telemetry_script),
        "--diskspd", str(args.diskspd),
        "--boot-timeout", str(args.boot_timeout),
    ]
    if not args.diskspd_write_through:
        argv.append("--no-diskspd-write-through")
    if args.raw_device is not None:
        argv += ["--raw-device", str(args.raw_device)]
    argv += ["--data-model", args.data_model]
    argv += ["--cache", args.cache]
    return argv


def run_config(template: base.Config, name: str, spec: QemuConfig,
               args: argparse.Namespace, host_baseline: bool,
               top_run: Path, round_index: int,
               record: Optional[dict] = None) -> dict:
    """Run one configuration once and return its measurements.

    The caller handles exceptions: a broken configuration must not lose the
    results of the others. When the caller passes a dict, the identifying
    fields are written into it before the first operation that can fail, so
    a failed run still leaves its argv and run directory in the report.
    """
    run_dir = top_run / f"{name}-r{round_index:02d}"
    cfg = dataclasses.replace(
        template, run_dir=run_dir, rounds=1, keep_vm=args.keep_vm,
        boot_only=False, dry_run=False, host_baseline=False,
        aio=spec.aio, iothread=spec.iothread, iothread_vq=spec.iothread_vq,
        scsi_model=spec.scsi_model, prefill_raw=args.prefill_raw)
    if record is None:
        record = {}
    record.update({
        "config": name,
        "round": round_index,
        "backend": args.backend,
        "qemu_config": dataclasses.asdict(spec),
        "run_dir": str(run_dir),
        "qemu_argv": base.build_qemu_argv(cfg),
    })
    base.log(f"{name} round {round_index}: {run_dir}")
    disks = []
    swtpm: Optional[Any] = None
    proc: Optional[Any] = None
    qga: Optional[base.Qga] = None
    qmp: Optional[base.Qmp] = None
    sampler: Optional["Sampler"] = None
    try:
        disks = base.prepare_run_dir(cfg)
        if host_baseline:
            record["host_baseline"] = base.run_host_baseline(cfg)
        swtpm = base.start_swtpm(cfg)
        proc, qga = base.start_vm(cfg)
        record["qemu_pid"] = proc.pid
        mapping = base.guest_map_disks(qga, disks)
        qga.put_file(cfg.diskspd, base.GUEST_DISKSPD)
        telemetry_ready = False
        if Path(cfg.telemetry_script).exists():
            try:
                qga.put_file(cfg.telemetry_script,
                             base.GUEST_TELEMETRY_SCRIPT)
                telemetry_ready = True
            except Exception as exc:  # noqa: BLE001 - phases are optional
                record["telemetry_error"] = f"upload failed: {exc}"
        numbers = [mapping[disk.serial]["number"] for disk in disks]

        if args.warmup:
            base.log(f"{name}: warmup {args.warmup}s")
            base.run_diskspd(cfg, qga, numbers, duration=args.warmup,
                             warmup=0, random_io=True)

        try:
            qmp = base.Qmp(run_dir / "qmp.sock")
        except base.HarnessError as exc:
            record["qmp_error"] = str(exc)

        before = None
        if telemetry_ready:
            before = _try_snapshot(qga, record)

        sampler = Sampler(qmp, proc.pid)
        sampler.start()
        sampler.wait_first()
        base.log(f"{name}: measured {args.duration}s")
        workload = base.run_diskspd(cfg, qga, numbers,
                                    duration=args.duration, warmup=0,
                                    random_io=True)
        sampler.stop()
        sampler.join(timeout=base.QMP_TIMEOUT_S + 10.0)
        samples = list(sampler.samples)
        if sampler.is_alive():
            record.setdefault("sampler_errors", []).append(
                "sampler did not stop; final sample skipped")
        else:
            try:
                samples.append(sampler.sample_once())
            except Exception as exc:  # noqa: BLE001 - final sample optional
                record.setdefault("sampler_errors", []).append(
                    f"final sample: {exc}")

        after = None
        if before is not None:
            after = _try_snapshot(qga, record)

        record["diskspd"] = {
            "command": workload.get("command"),
            "sections": workload.get("sections"),
            "percentiles": workload.get("percentiles"),
            "cpu": workload.get("cpu"),
        }
        summarize(record, samples, before, after, workload,
                  thread_classes=sampler.thread_classes, pid=proc.pid)
        record["samples"] = samples
        record["ok"] = True
        return record
    finally:
        if sampler is not None:
            sampler.stop()
            sampler.join(timeout=10.0)
        if qmp is not None:
            qmp.close()
        if proc is not None:
            base.stop_vm(cfg, proc, qga)
        if swtpm is not None and swtpm.poll() is None:
            swtpm.terminate()
            try:
                swtpm.wait(timeout=10)
            except Exception:  # noqa: BLE001
                swtpm.kill()
        base.cleanup_run_dir(cfg)


def _try_snapshot(qga: base.Qga, record: dict) -> Optional[dict]:
    """Snapshot telemetry, remembering why it was unavailable."""
    try:
        data = base.snapshot(qga)
    except Exception as exc:  # noqa: BLE001 - phases must never abort a run
        # This is where a v2 driver's rejected layout lands. Keep the
        # performance matrix running; only the phase columns are lost.
        record["telemetry_error"] = str(exc)
        return None
    adapters = data.get("adapters") or []
    versions = sorted({int(a.get("version") or 0) for a in adapters})
    if versions:
        record["telemetry_versions"] = versions
    if not adapters:
        detail = (data.get("_stderr") or "").strip()
        record["telemetry_error"] = (
            "no telemetry adapter answered"
            + (f": {detail[:500]}" if detail else ""))
        return None
    return data


class Sampler(threading.Thread):
    """Poll blockstats and process CPU while the guest workload runs."""

    def __init__(self, qmp: Optional[base.Qmp], pid: int,
                 interval: float = SAMPLE_INTERVAL_S):
        super().__init__(daemon=True)
        self.qmp = qmp
        self.pid = pid
        self.interval = interval
        self._stop_event = threading.Event()
        self._first = threading.Event()
        self.samples: list[dict] = []
        # QEMU thread names are not reliable in every build (some report the
        # process name for every thread), so ask the monitor which tids are
        # iothreads and which are vCPUs. The main thread is the process tid.
        self.thread_classes = self._query_thread_classes()

    def _query_thread_classes(self) -> dict[int, str]:
        if self.qmp is None:
            return {}
        classes: dict[int, str] = {}
        for command, label in (("query-iothreads", "iothread"),
                               ("query-cpus-fast", "vcpu")):
            try:
                result = self.qmp.call(command)
            except Exception:  # noqa: BLE001 - classification is optional
                continue
            for item in result or []:
                tid = item.get("thread-id") if isinstance(item, dict) else None
                if isinstance(tid, int):
                    classes[tid] = label
        return classes

    def sample_once(self) -> dict:
        sample: dict[str, Any] = {
            "t": time.monotonic(),
            "blockstats": None,
            "cpu_threads": None,
            "cpu_total": None,
            "errors": [],
        }
        if self.qmp is not None:
            try:
                sample["blockstats"] = base.blockstats_totals(
                    self.qmp.query_blockstats())
            except Exception as exc:  # noqa: BLE001 - keep sampling CPU
                sample["errors"].append(f"blockstats: {exc}")
        try:
            threads, total = base.read_process_cpu(self.pid)
            sample["cpu_threads"] = threads
            sample["cpu_total"] = total
        except Exception as exc:  # noqa: BLE001
            sample["errors"].append(f"cpu: {exc}")
        return sample

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                sample = self.sample_once()
            except Exception as exc:  # noqa: BLE001 - never kill the run
                sample = {"t": time.monotonic(), "blockstats": None,
                          "cpu_threads": None, "cpu_total": None,
                          "errors": [f"sample: {exc}"]}
            self.samples.append(sample)
            self._first.set()
            self._stop_event.wait(self.interval)

    def stop(self) -> None:
        self._stop_event.set()

    def wait_first(self, timeout: float = 5.0) -> None:
        self._first.wait(timeout)


def classify_thread(comm: str, tid: Optional[int] = None,
                    classes: Optional[dict] = None,
                    pid: Optional[int] = None) -> str:
    if pid is not None and tid == pid:
        return "main"
    if classes and tid in classes:
        return classes[tid]
    name = comm.lower()
    if "kvm" in name or name.startswith("cpu"):
        return "vcpu"
    if "iothread" in name:
        return "iothread"
    return "other"


def thread_rates(first: dict, last: dict, elapsed: float,
                 classes: Optional[dict] = None,
                 pid: Optional[int] = None) -> dict:
    before = {tid: ticks for tid, _, ticks in first.get("cpu_threads") or []}
    rows = []
    for tid, comm, ticks in last.get("cpu_threads") or []:
        if tid not in before or elapsed <= 0:
            continue
        rows.append({
            "tid": tid,
            "comm": comm,
            "class": classify_thread(comm, tid, classes, pid),
            "cores": max(0, ticks - before[tid]) / base.CLK_TCK / elapsed,
        })
    rows.sort(key=lambda row: row["cores"], reverse=True)
    by_class: dict[str, float] = {}
    for row in rows:
        by_class[row["class"]] = by_class.get(row["class"], 0.0) + row["cores"]
    return {"top": rows[:8], "by_class": by_class}


def phase_averages(delta: dict) -> dict:
    def average(sum_field: str, count_field: str) -> Optional[float]:
        total = base.sum_queues(delta, sum_field)
        count = base.sum_queues(delta, count_field)
        return total / count if count else None

    return {
        "submit_us": average("submitkick_sumus", "submitkick_count"),
        "device_us": average("device_sumus", "device_count"),
        "complete_us": average("complete_sumus", "complete_count"),
        "submitkick_count": base.sum_queues(delta, "submitkick_count"),
        "device_count": base.sum_queues(delta, "device_count"),
        "complete_count": base.sum_queues(delta, "complete_count"),
        "kicks": base.sum_queues(delta, "kicks"),
        "kicks_skipped": base.sum_queues(delta, "kicksskipped"),
        "wakeups": base.sum_queues(delta, "wakeups"),
        "empty_wakeups": base.sum_queues(delta, "emptywakeups"),
        "kicks_deferred": base.sum_queues(delta, "kicksdeferred"),
        "poll_rounds": base.sum_queues(delta, "pollrounds"),
        "poll_empty": base.sum_queues(delta, "pollempty"),
    }


def summarize(record: dict, samples: list, before: Optional[dict],
              after: Optional[dict], workload: dict,
              thread_classes: Optional[dict] = None,
              pid: Optional[int] = None) -> None:
    totals = (workload.get("sections") or {}).get("Total IO") or {}
    record["guest"] = {
        "iops": totals.get("iops"),
        "mib_s": totals.get("mib_s"),
        "avg_lat_ms": totals.get("avg_lat_ms"),
        "p99_ms": (workload.get("percentiles") or {}).get(99),
        "cpu": workload.get("cpu"),
    }

    block_samples = [s for s in samples if s.get("blockstats")]
    if len(block_samples) >= 2:
        first, last = block_samples[0], block_samples[-1]
        elapsed = last["t"] - first["t"]
        if elapsed > 0:
            record["block"] = base.blockstats_rates(
                first["blockstats"], last["blockstats"], elapsed)
            record["block"]["samples"] = len(block_samples)

    cpu_samples = [s for s in samples if s.get("cpu_total") is not None]
    if len(cpu_samples) >= 2:
        first, last = cpu_samples[0], cpu_samples[-1]
        elapsed = last["t"] - first["t"]
        if elapsed > 0:
            record["qemu_cpu_cores"] = (
                max(0, last["cpu_total"] - first["cpu_total"]) /
                base.CLK_TCK / elapsed)
            record["qemu_threads"] = thread_rates(
                first, last, elapsed, thread_classes, pid)

    if before is not None and after is not None:
        delta = base.deltas(before, after)
        record["telemetry_delta"] = delta
        record["phase"] = phase_averages(delta)
        versions = record.get("telemetry_versions")
        if versions:
            record["phase"]["version"] = versions

    host = record.get("host_baseline") or {}
    host_iops = (host.get("total") or {}).get("iops")
    if host_iops and totals.get("iops") is not None:
        record["guest_host_percent"] = totals["iops"] / host_iops * 100.0


# ----------------------------------------------------------------------
# Aggregation and reporting
# ----------------------------------------------------------------------

def _dig(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def aggregate(records: list[dict]) -> dict:
    successful = [r for r in records if r.get("ok")]
    row: dict[str, Any] = {
        "config": records[0].get("config") if records else None,
        "rounds_ok": len(successful),
        "errors": [{"round": r.get("round"), "error": r.get("error")}
                   for r in records if not r.get("ok")],
    }

    def median(*path: str) -> Optional[float]:
        values = []
        for record in successful:
            value = _dig(record, *path)
            if isinstance(value, (int, float)):
                values.append(float(value))
        return statistics.median(values) if values else None

    row.update({
        "guest_iops": median("guest", "iops"),
        "guest_mib_s": median("guest", "mib_s"),
        "guest_avg_lat_ms": median("guest", "avg_lat_ms"),
        "guest_p99_ms": median("guest", "p99_ms"),
        "host_iops": median("host_baseline", "total", "iops"),
        "host_avg_lat_ms": median("host_baseline", "total", "avg_lat_ms"),
        "guest_host_percent": median("guest_host_percent"),
        "block_ops_s": median("block", "ops_per_s"),
        "block_avg_lat_ms": median("block", "avg_lat_ms"),
        "block_rd_lat_ms": median("block", "rd_avg_lat_ms"),
        "block_wr_lat_ms": median("block", "wr_avg_lat_ms"),
        "block_queue_depth": median("block", "queue_depth"),
        "qemu_cpu_cores": median("qemu_cpu_cores"),
        "main_cores": median("qemu_threads", "by_class", "main"),
        "iothread_cores": median("qemu_threads", "by_class", "iothread"),
        "vcpu_cores": median("qemu_threads", "by_class", "vcpu"),
        "submit_us": median("phase", "submit_us"),
        "device_us": median("phase", "device_us"),
        "complete_us": median("phase", "complete_us"),
        "kicks": median("phase", "kicks"),
        "kicks_skipped": median("phase", "kicks_skipped"),
        "wakeups": median("phase", "wakeups"),
        "empty_wakeups": median("phase", "empty_wakeups"),
        "kicks_deferred": median("phase", "kicks_deferred"),
        "poll_rounds": median("phase", "poll_rounds"),
        "poll_empty": median("phase", "poll_empty"),
    })
    return row


def _fmt(value: Any, spec: str = ".0f") -> str:
    if value is None:
        return "-"
    try:
        return format(float(value), spec)
    except (TypeError, ValueError):
        return "-"


def print_table(rows: list[dict]) -> None:
    print()
    print("Configuration comparison (medians over rounds)")
    columns = (
        ("config", 18, None),
        ("guest IOPS", 11, ".0f"),
        ("host IOPS", 11, ".0f"),
        ("guest/host %", 13, ".1f"),
        ("guest avg ms", 13, ".3f"),
        ("qemu block ops/s", 17, ".0f"),
        ("block avg ms", 13, ".3f"),
        ("qemu CPU cores", 15, ".2f"),
        ("device us", 11, ".1f"),
        ("submit us", 11, ".1f"),
        ("complete us", 12, ".1f"),
    )
    header = "  ".join(
        f"{title:<{width}}" if spec is None else f"{title:>{width}}"
        for title, width, spec in columns)
    print(header)
    for row in rows:
        values = (
            row.get("config"),
            row.get("guest_iops"),
            row.get("host_iops"),
            row.get("guest_host_percent"),
            row.get("guest_avg_lat_ms"),
            row.get("block_ops_s"),
            row.get("block_avg_lat_ms"),
            row.get("qemu_cpu_cores"),
            row.get("device_us"),
            row.get("submit_us"),
            row.get("complete_us"),
        )
        cells = []
        for (title, width, spec), value in zip(columns, values):
            text = str(value) if spec is None else _fmt(value, spec)
            cells.append(f"{text:<{width}}" if spec is None
                         else f"{text:>{width}}")
        print("  ".join(cells))
    print()


def print_interpretation(rows: list[dict], host_baseline: bool) -> None:
    print("Interpretation")
    usable = [row for row in rows if row.get("guest_iops") is not None]
    if not usable:
        print("  No configuration produced a measurement.")
        print()
        return
    by_name = {row["config"]: row for row in usable}
    findings = []

    baseline = by_name.get("baseline")
    iothread_rows = [row for name, row in by_name.items()
                     if name == "iothread" or name.startswith("iothread-vq")]
    main_loop_finding = False
    if (baseline and baseline["guest_iops"] > 0 and iothread_rows):
        best = max(iothread_rows, key=lambda row: row["guest_iops"])
        cores = baseline.get("qemu_cpu_cores")
        main_cores = baseline.get("main_cores")
        main_limited = main_cores is not None and main_cores >= 0.90
        cpu_limited = main_limited or (
            cores is not None and
            MAIN_LOOP_CORES_RANGE[0] <= cores <= MAIN_LOOP_CORES_RANGE[1])
        recovered = best["guest_iops"] > (baseline["guest_iops"] *
                                          IOTHREAD_RECOVERY_FACTOR)
        if cpu_limited and recovered:
            if main_limited:
                cpu_text = f"{main_cores:.2f} cores in the main thread"
            elif cores is not None:
                cpu_text = f"{cores:.2f} cores"
            else:
                cpu_text = "unknown CPU"
            findings.append(
                f"QEMU's main loop looks like the limit: baseline runs at "
                f"{cpu_text} and {best['config']} raises guest IOPS from "
                f"{baseline['guest_iops']:.0f} to {best['guest_iops']:.0f} "
                f"(+{best['guest_iops'] / baseline['guest_iops'] * 100 - 100:.1f}%).")
            main_loop_finding = True

    if host_baseline and not main_loop_finding:
        for row in usable:
            host_iops = row.get("host_iops")
            block_ops = row.get("block_ops_s")
            cores = row.get("qemu_cpu_cores")
            if (host_iops and block_ops is not None and cores is not None
                    and block_ops < host_iops * HOST_IDLE_OPS_FRACTION
                    and cores < HOST_IDLE_MAX_CORES):
                findings.append(
                    f"{row['config']}: the host block layer sees only "
                    f"{block_ops:.0f} ops/s versus the {host_iops:.0f} IOPS "
                    f"fio baseline while QEMU uses {cores:.2f} cores, so the "
                    f"guest/QEMU side is not keeping the host busy.")
                break

        for row in usable:
            host_iops = row.get("host_iops")
            device_us = row.get("device_us")
            block_lat = row.get("block_avg_lat_ms")
            guest_iops = row.get("guest_iops")
            cores = row.get("qemu_cpu_cores")
            if (host_iops and device_us is not None and block_lat
                    and guest_iops and
                    guest_iops < host_iops * HOST_IDLE_OPS_FRACTION
                    and cores is not None and cores < HOST_IDLE_MAX_CORES):
                low, high = DEVICE_MATCH_RANGE
                if low <= (device_us / 1000.0) / block_lat <= high:
                    findings.append(
                        f"{row['config']}: guest device phase "
                        f"({device_us:.0f} us) matches host block latency "
                        f"({block_lat:.3f} ms) while guest IOPS are "
                        f"{guest_iops:.0f}, so the host storage/backing "
                        f"configuration is the limit.")
                    break

    for row in usable:
        device_us = row.get("device_us")
        guest_lat = row.get("guest_avg_lat_ms")
        if device_us is not None and guest_lat:
            fraction = (device_us / 1000.0) / guest_lat
            if fraction < DEVICE_SMALL_LATENCY_FRACTION:
                findings.append(
                    f"{row['config']}: the device phase is only "
                    f"{fraction * 100:.0f}% of the {guest_lat:.3f} ms guest "
                    f"latency ({device_us:.0f} us of it), so the guest "
                    f"driver/completion path dominates the wait.")
                break

    if findings:
        for finding in findings:
            print(f"  - {finding}")
    else:
        print("  No single rule matched; treat the table as the evidence and "
              "compare the configs directly.")
    if not any(row.get("device_us") is not None for row in usable):
        print("  Phase columns are empty: this driver reports v1 (no phase "
              "counters) or a version the parser rejects. Build the driver "
              "from this branch for the v3 phase split.")
    print()


def _jsonable(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def main(argv: Optional[list] = None) -> int:
    args = parse_args(argv)
    configs = select_configs(args.configs)
    if args.host_baseline is None:
        host_baseline = args.backend == "raw"
    else:
        host_baseline = args.host_baseline
    if host_baseline and args.backend != "raw":
        raise base.HarnessError("--host-baseline requires --backend raw")
    if host_baseline and args.cache != "none":
        # A page-cached guest workload is not comparable to the direct-I/O
        # fio baseline; drop the baseline rather than record a bad number.
        if args.host_baseline is None:
            base.log("host baseline disabled: --cache " + args.cache +
                     " runs the guest through the host page cache")
            host_baseline = False
        else:
            raise base.HarnessError(
                "--host-baseline is only comparable with --cache none")

    template = base.parse_args(build_base_argv(args))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    top_run = args.run_dir or (
        base.HOME / "VirtualMachines" / "qemu" / "vioscsi-perf" /
        f"{stamp}-diagnose-{args.backend}")
    json_out = args.json_out or (top_run / "diagnose.json")

    if args.dry_run:
        for name, spec in configs:
            cfg = dataclasses.replace(
                template, run_dir=top_run / f"{name}-r01",
                backend=args.backend, aio=spec.aio,
                iothread=spec.iothread, iothread_vq=spec.iothread_vq,
                scsi_model=spec.scsi_model, prefill_raw=args.prefill_raw)
            print(f"# {name}")
            print(shlex.join(base.build_qemu_argv(cfg)))
            if host_baseline:
                print(shlex.join(base.build_fio_argv(cfg)))
        return 0

    check_inputs(args, host_baseline)
    top_run.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "args": _jsonable(vars(args)),
        "host_baseline": host_baseline,
        "configs": {},
    }
    try:
        for name, spec in configs:
            records = []
            for round_index in range(1, args.rounds + 1):
                partial: dict = {}
                try:
                    record = run_config(template, name, spec, args,
                                        host_baseline, top_run, round_index,
                                        record=partial)
                except Exception as exc:  # noqa: BLE001 - one config only
                    base.log(f"{name} round {round_index} failed: {exc}")
                    record = partial
                    record.update({"config": name, "round": round_index,
                                   "ok": False, "error": str(exc)})
                records.append(record)
                if record.get("ok"):
                    guest = record.get("guest") or {}
                    base.log(
                        f"{name} round {round_index}: "
                        f"{_fmt(guest.get('iops'))} IOPS, "
                        f"{_fmt(guest.get('avg_lat_ms'), '.3f')} ms avg")
            aggregate_row = aggregate(records)
            report["configs"][name] = {
                "qemu_config": dataclasses.asdict(spec),
                "rounds": records,
                "aggregate": aggregate_row,
            }
            base.log(f"{name}: {aggregate_row['rounds_ok']}/{args.rounds} "
                     f"rounds ok")
    finally:
        report["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(_jsonable(report), indent=2))
        base.log(f"report: {json_out}")

    rows = [entry["aggregate"] for entry in report["configs"].values()]
    print_table(rows)
    print_interpretation(rows, host_baseline)
    if all(row.get("guest_iops") is None for row in rows):
        print("error: every configuration failed", file=sys.stderr)
        return 1
    return 0


def check_inputs(args: argparse.Namespace, host_baseline: bool) -> None:
    required = [
        (args.qemu, "QEMU"),
        (args.qemu_img, "qemu-img"),
        (args.golden, "golden boot image"),
        (args.diskspd, "diskspd.exe"),
    ]
    if host_baseline:
        required.append((base.DEFAULT_FIO, "fio"))
    for path, what in required:
        if not Path(path).exists():
            raise base.HarnessError(f"{what} not found: {path}")
    if not Path(args.golden_tpm_dir).is_dir():
        raise base.HarnessError(
            f"golden TPM state not found: {args.golden_tpm_dir}")
    if not Path("/dev/kvm").exists():
        raise base.HarnessError("/dev/kvm is missing")
    if not Path(args.telemetry_script).exists():
        base.log("warning: telemetry script not found at "
                 f"{args.telemetry_script}; phase data will be unavailable")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except base.HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
