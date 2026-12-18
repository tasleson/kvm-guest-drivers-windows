<#
.SYNOPSIS
    Measure how much one call costs for every clock a vioscsi miniport can read.

.DESCRIPTION
    Calls the TimerCost method of the root\wmi class VioScsiTelemetryGuid on every vioscsi
    adapter. The driver times a tight loop of calls to each clock source (KeQueryInterruptTime,
    KeQueryTickCount, KeQuerySystemTime, StorPortQuerySystemTime, KeQueryUnbiasedInterruptTime,
    KeQueryPerformanceCounter, StorPortQueryPerformanceCounter, KeQueryInterruptTimePrecise,
    KeQuerySystemTimePrecise, __rdtsc and __rdtscp) and returns the calls made, the elapsed QPC
    ticks and the elapsed TSC cycles. It also times an empty loop of the same shape; that
    baseline is subtracted to give the "net" columns. Each source runs for at most about 20 ms
    at DISPATCH_LEVEL, so a slow source may make fewer calls than -Iterations.

    The result depends on the hypervisor clocksource, which is the point: a QPC frequency of
    10 MHz most likely means QPC is served from the TSC or the reference TSC page (cheap); 14.318 MHz means
    the HPET and 3.579545 MHz the ACPI PM timer (both trap to the host and cost far more).
    Sources whose Calls is 0 (the TSC sources on a non-x86 build) are shown as n/a.

    Requires Administrator rights and a vioscsi driver that has the TimerCost method.

.PARAMETER Iterations
    Calls per source. 0 selects the driver default of 100000; the driver clamps it to 1000000.

.PARAMETER InstanceName
    Query only WMI instances whose InstanceName matches this (wildcard) pattern,
    instead of every vioscsi adapter.

.EXAMPLE
    .\GetVioScsiTimerCost.ps1

.EXAMPLE
    .\GetVioScsiTimerCost.ps1 -Iterations 500000 -InstanceName '*PCIID*'
#>

#  Copyright (c) 2026 Red Hat, Inc. and/or its affiliates. All rights reserved.

#  Redistribution and use in source and binary forms, with or without
#  modification, are permitted provided that the following conditions
#  are met:
#  1. Redistributions of source code must retain the above copyright
#     notice, this list of conditions and the following disclaimer.
#  2. Redistributions in binary form must reproduce the above copyright
#     notice, this list of conditions and the following disclaimer in the
#     documentation and/or other materials provided with the distribution.
#  3. Neither the names of the copyright holders nor the names of their contributors
#     may be used to endorse or promote products derived from this software
#     without specific prior written permission.
#  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
#  ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
#  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
#  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE
#  FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
#  DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
#  OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
#  HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
#  LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
#  OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
#  SUCH DAMAGE.

[CmdletBinding()]
param (
    [uint32]$Iterations = 100000,
    [string]$InstanceName
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Must match VIOSCSI_TIMER_SOURCE_COUNT and its index order in vioscsidt.h.
$SourceNames = @(
    'Empty loop (baseline)', 'KeQueryInterruptTime', 'KeQueryTickCount', 'KeQuerySystemTime',
    'StorPortQuerySystemTime', 'KeQueryUnbiasedInterruptTime', 'KeQueryPerformanceCounter',
    'StorPortQueryPerformanceCounter', 'KeQueryInterruptTimePrecise', 'KeQuerySystemTimePrecise',
    '__rdtsc', '__rdtscp'
)

function Get-QpcHint {
    param ([double]$Frequency)
    if ($Frequency -eq 10000000) {
        return 'QPC 10 MHz: likely TSC / reference TSC page (Win10+ reports 10 MHz for most sources; trust the ns/call)'
    }
    if ([math]::Abs($Frequency - 14318180) -lt 10000) {
        return 'QPC 14.318 MHz: HPET, each read traps to the host'
    }
    if ([math]::Abs($Frequency - 3579545) -lt 1000) {
        return 'QPC 3.579545 MHz: ACPI PM timer, each read traps to the host'
    }
    return 'QPC frequency is not one of the usual clocksources (10 MHz TSC, 14.318 MHz HPET, 3.579545 MHz ACPI PM)'
}

function Write-TimerCost {
    param ($Result)

    $count = [int]$Result.SourceCount
    $freq = [double]$Result.QpcFrequency
    $calls = @($Result.Calls)
    $ticks = @($Result.QpcTicks)
    $cycles = @($Result.TscCycles)

    # Per-call cost; $null when the source did not run.
    $ns = @(0..($count - 1) | ForEach-Object {
        if ($calls[$_] -gt 0) { [double]$ticks[$_] * 1e9 / $freq / [double]$calls[$_] } else { $null }
    })
    $cyc = @(0..($count - 1) | ForEach-Object {
        if ($calls[$_] -gt 0 -and $cycles[$_] -gt 0) { [double]$cycles[$_] / [double]$calls[$_] } else { $null }
    })

    $rows = foreach ($i in 0..($count - 1)) {
        $name = if ($i -lt $SourceNames.Count) { $SourceNames[$i] } else { "Source $i" }
        $netNs = $null
        $netCyc = $null
        if ($i -gt 0 -and $null -ne $ns[$i] -and $null -ne $ns[0]) { $netNs = [math]::Max(0, $ns[$i] - $ns[0]) }
        if ($i -gt 0 -and $null -ne $cyc[$i] -and $null -ne $cyc[0]) { $netCyc = [math]::Max(0, $cyc[$i] - $cyc[0]) }
        [PSCustomObject]@{
            Source     = $name
            Calls      = $calls[$i]
            'ns/call'  = if ($null -ne $ns[$i]) { '{0:N2}' -f $ns[$i] } else { 'n/a' }
            'net ns'   = if ($null -ne $netNs) { '{0:N2}' -f $netNs } else { 'n/a' }
            'cyc/call' = if ($null -ne $cyc[$i]) { '{0:N1}' -f $cyc[$i] } else { 'n/a' }
            'net cyc'  = if ($null -ne $netCyc) { '{0:N1}' -f $netCyc } else { 'n/a' }
        }
    }

    Write-Host ('{0:N0} Hz QPC, clock tick {1:N3} ms (TimeIncrement {2} x 100 ns)' -f $freq, ($Result.TimeIncrement / 10000.0), $Result.TimeIncrement)
    Write-Host (Get-QpcHint $freq)
    $rows | Format-Table -AutoSize | Out-Host
    Write-Host 'net = raw minus the empty-loop baseline (loop and sink overhead). A source that hit the 20 ms budget made fewer than the requested calls.'
}

# ===== Step 1: find the vioscsi adapters ====================================
try {
    # One instance per vioscsi adapter. Needs Administrator rights.
    $instances = @(Get-CimInstance -Namespace root\wmi -ClassName VioScsiTelemetryGuid -ErrorAction Stop)
    if ($InstanceName) {
        $instances = @($instances | Where-Object { $_.InstanceName -like $InstanceName })
    }
} catch {
    Write-Warning "Cannot enumerate root\wmi class VioScsiTelemetryGuid (is the driver loaded and are you Administrator?): $($_.Exception.Message)"
    return
}
if (-not $instances) {
    if ($InstanceName) {
        Write-Warning "No VioScsiTelemetryGuid instance matches '$InstanceName'"
    } else {
        Write-Warning 'No vioscsi adapters expose the VioScsiTelemetryGuid WMI class'
    }
    return
}

# ===== Step 2: run the benchmark on every adapter ===========================
foreach ($instance in $instances) {
    $source = $instance.InstanceName
    try {
        $result = Invoke-CimMethod -InputObject $instance -MethodName TimerCost `
            -Arguments @{ Iterations = $Iterations }
    } catch {
        Write-Warning "${source}: $($_.Exception.Message)"
        continue
    }
    Write-Host ''
    Write-Host "== $source (Iterations $Iterations) =="
    Write-TimerCost $result
}
