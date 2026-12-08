# vioscsi performance tools

Two harnesses live here. Both boot the same golden Windows image through a
throwaway qcow2 overlay, so the golden image is never modified, and both drive
the guest through the QEMU guest agent: diskspd is uploaded and run against the
raw `PhysicalDriveN` devices, and the telemetry parser is uploaded and run over
WMI. Neither tool needs anything pre-staged in the guest.

## Telemetry overhead harness

`vioscsi_telemetry_perf.py` measures what vioscsi's I/O telemetry costs and
checks that its counters match the I/O the guest actually issued. It runs the
same random 4K diskspd mix twice per round, once with telemetry enabled and
once disabled through the WMI `SetEnabled` method, and compares the medians.
While telemetry is off the counters must stay frozen, which proves the switch
took effect. Separate known I/O passes validate the per-queue, per-target and
status counters against diskspd's own numbers.

Run it with no arguments for the raw backend, eight disks and three on/off
rounds:

```
Tools/perf/vioscsi_telemetry_perf.py
Tools/perf/vioscsi_telemetry_perf.py --backend null
Tools/perf/vioscsi_telemetry_perf.py --boot-only       # smoke-test boot
Tools/perf/vioscsi_telemetry_perf.py --dry-run         # print QEMU argv
```

`--backend raw` uses preallocated files with `cache=none` and measures the
driver against real host storage. `--backend null` uses QEMU's null-co block
driver, which removes storage from the picture and leaves the guest driver and
QEMU's virtio-scsi path as the only cost. Results are written to
`results.json` in the run directory, including the QEMU command line and all
per-run counter deltas.

The QEMU block configuration is selectable:

```
--aio threads|io_uring|native
--iothread N                 # create N iothreads
--iothread-vq                # map request virtqueues across them
--scsi-model virtio-scsi-pci|virtio-scsi|virtio-scsi-pci-non-transitional
```

`--iothread N` with no `--iothread-vq` attaches a single iothread to the
controller and is only meaningful for `N=1`. With `--iothread-vq`, the request
queues `0 .. num_queues-1` are mapped round-robin across the N iothreads and
the controller is emitted in QEMU's JSON `-device` form, which is the only form
that can carry the mapping. The disks on that controller are emitted as JSON
objects too: QEMU realizes legacy comma-form devices before JSON devices, so a
comma-form `scsi-hd` would not find the controller's bus yet. `--dry-run`
prints a shell-parseable command line, including the quoted JSON.

`--host-baseline` (raw backend only) runs fio over the same data files before
QEMU boots and records the result under `host_baseline` in `results.json`. The
guest and host runs never share the files at the same time. `--host-fio-engine`
selects the fio ioengine (default `libaio`, the conventional O_DIRECT
comparison; `io_uring` and `psync` are also available).

Fresh raw files come from `fallocate()`, which creates unwritten extents: those
read as zero without touching storage, so a random-read workload looks much
faster than it is. The diagnosis harness therefore prefills the data files
before running (`--prefill-raw`, on by default); the base harness leaves it off
unless asked, because its A/B comparison does not need a host baseline.

`--raw-device PATH` (base harness; `--disks 1`, raw backend) exposes an
existing block device as the single data disk instead of creating a file under
the run directory. The device is used as-is: it is not formatted, prefilled or
cleaned up, and its contents are destroyed. This is how to compare a file on a
filesystem with the block device directly on the same hardware.

diskspd `-Sh` disables the Windows write cache, which makes guest writes
write-through. The host fio baseline adds `--sync=1` when that flag is in use,
so both sides have the same durability semantics. Use
`--no-diskspd-write-through` on either harness to compare with the write cache
enabled instead; then the host baseline does not force `O_SYNC`.

## Bottleneck diagnosis harness

`vioscsi_perf_diagnose.py` answers a different question: why is the guest
slower than the host? It runs the same short random 4K workload under several
QEMU configurations, measures a host fio baseline on identical raw files, and
samples the host side while each guest run is in progress.

The configuration matrix is fixed. `baseline` reproduces the original harness
(`aio=threads`, no iothread, `virtio-scsi-pci`). `io-uring` selects
`aio=io_uring`, and `aio-native` selects QEMU's Linux AIO engine (the same
kernel AIO path the host fio `libaio` baseline uses; it requires
`cache=none`). `iothread` adds one iothread to the controller.
`iothread-vq-2`, `iothread-vq-4` and `iothread-vq-8` use `aio=io_uring` with
that many iothreads and map the request virtqueues across them.
`virtio-scsi-modern` uses the `virtio-scsi-pci-non-transitional` device model
with `io_uring`; QEMU treats `virtio-scsi` as an alias of `virtio-scsi-pci`, so
that name would duplicate `io-uring`. The
default run covers `baseline,io-uring,iothread,iothread-vq-4,iothread-vq-8`;
select your own with `--configs`.

```
Tools/perf/vioscsi_perf_diagnose.py                    # full default matrix
Tools/perf/vioscsi_perf_diagnose.py --configs baseline,iothread
Tools/perf/vioscsi_perf_diagnose.py --duration 20 --warmup 5 --rounds 3
Tools/perf/vioscsi_perf_diagnose.py --backend null --no-host-baseline
Tools/perf/vioscsi_perf_diagnose.py --dry-run          # QEMU and fio commands
```

For every configuration and round the tool prepares a fresh run directory,
overlay and raw files. When enabled, fio runs first, then the VM boots, the
disks are mapped and diskspd is uploaded. After a separate warmup pass, a
background thread samples QMP `query-blockstats` and `/proc/<pid>/task/*/stat`
once per second while the measured diskspd run is in progress. The samples
bracket the workload, so the report can compare guest IOPS with the host block
layer and with per-thread QEMU CPU time.

The table has one row per configuration (the median over rounds): guest IOPS,
host fio IOPS, guest/host percentage, guest average latency, host block-layer
ops/s and average latency, QEMU CPU in cores, and the three guest latency
phases. The interpretation section applies a small set of explicit rules and
prints only those the numbers support: a QEMU main-loop limit when CPU sits
near one core and iothread configurations recover IOPS; a guest/QEMU limit when
the host block layer is far below the fio baseline while QEMU CPU is low; a
host storage limit when host block latency matches the guest device phase; and
a guest completion-path limit when the device phase is only a small part of
guest latency.

The JSON report (default `<run-dir>/diagnose.json`, or `--json-out PATH`)
contains the arguments, the matrix, every round's measurements, the raw QMP and
CPU samples, the telemetry counter deltas and the host baseline, so a result
can be inspected after the fact. A failing configuration is recorded and the
rest of the matrix continues; the tool exits nonzero only if every
configuration failed or an input is missing.

## Telemetry versions and the phase split

The diagnose tool uses the per-queue phase counters from telemetry version 3:
submit-to-kick, kick-to-used (the device phase, covering QEMU and the host),
and used-to-complete. Their averages are computed from the counter deltas over
the measured run, not stored in the snapshot. They need a driver built from
this branch.

A version 1 driver still works: it has no phase counters, so the three phase
columns stay empty and the rest of the matrix is unaffected. A version 2
driver is deliberately rejected by the parser because its layout is unknown;
that rejection is treated as "phases unavailable", not as a failure. The
performance comparison never depends on telemetry being readable.

## Prerequisites

The golden image must contain qemu-guest-agent and a vioscsi driver, and its
TPM state must be present under `$VM_DIR/tpm`. diskspd must exist at the path
given by `--diskspd` (default
`/home/tasleson/bench-win2025/diskspd/amd64/diskspd.exe`), `/usr/bin/fio` is
needed for `--host-baseline`, and `/dev/kvm` must be available. The guest
telemetry script is read from `Tools/debug/GetVioScsiTelemetry.ps1` unless
`--telemetry-script` says otherwise.

The raw backend writes to scratch `dataN.raw` files in the run directory. The
golden image is only ever opened through the qcow2 overlay; neither tool
writes to it.
