[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{32}$')][string]$Nonce,
    [Parameter(Mandatory)][string]$Evidence,
    [Parameter(Mandatory)][ValidateRange(1, 1200)][int]$Seconds,
    [string]$CompletionMarker,
    [switch]$Rehearsal
)

$ErrorActionPreference = 'Stop'
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
. (Join-Path $PSScriptRoot 'g37_vbox.ps1')
$run = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
$sensor = ([guid]$run.pilot_candidate.virtualbox_uuid).ToString()
$client = ([guid]$run.client.virtualbox_uuid).ToString()
$sensorDisk = ([guid]$run.pilot_candidate.disk_uuid).ToString()
$clientDisk = ([guid]$run.client.disk_uuid).ToString()
if ($sensor -eq $client -or $sensor -eq [guid]::Empty.ToString() -or $client -eq [guid]::Empty.ToString()) {
    throw 'Expected two distinct approved replacement guests.'
}
if ($sensorDisk -eq $clientDisk -or $sensorDisk -eq [guid]::Empty.ToString() -or $clientDisk -eq [guid]::Empty.ToString()) {
    throw 'Expected two distinct approved guest disks.'
}
if (-not $Rehearsal -and (-not $CompletionMarker -or (Test-Path -LiteralPath $CompletionMarker))) {
    throw 'Live supervision requires a fresh host completion marker path.'
}
$serialMachine = if ($Rehearsal) { ([guid]$run.provisioning.rehearsal_vm).ToString() } else { $sensor }
$serialDisk = if ($Rehearsal) { ([guid]$run.provisioning.rehearsal_disk_uuid).ToString() } else { $sensorDisk }
if ($Rehearsal -and ($serialMachine -in @($sensor, $client, [guid]::Empty.ToString()) -or
    $serialDisk -in @($sensorDisk, $clientDisk, [guid]::Empty.ToString()))) {
    throw 'The serial rehearsal requires a distinct machine and disk.'
}
$pipeName = if ($Rehearsal) { 'sentinelai-g37-rehearsal' } else { 'sentinelai-g37-pilot' }
$pipeDeclaration = 'uartmode1="server,\\.\pipe\' + $pipeName + '"'
$clientPipeName = 'sentinelai-g37-client'
$mode = if ($Rehearsal) { 'Offline' } else { 'Live' }
$boundary = Join-Path $PSScriptRoot 'g37_host_boundary.ps1'
$approved = @(
    @{ Id = $sensor; Disk = $sensorDisk },
    @{ Id = $client; Disk = $clientDisk }
)

function Write-BoundarySnapshot {
    $payload = (& $boundary -Snapshot $run -Mode $mode | Out-String) | ConvertFrom-Json
    $serial = @(Invoke-G37VBox -Arguments @('showvminfo', $serialMachine, '--machinereadable'))
    if ($serial -notcontains ('UUID="' + $serialMachine + '"') -or
        $serial -notcontains ('"SATA-ImageUUID-0-0"="' + $serialDisk + '"') -or
        $serial -notcontains 'VMState="running"' -or $serial -notcontains $pipeDeclaration) {
        throw 'The dedicated G37 serial endpoint is unavailable or has changed.'
    }
    if ($Rehearsal -and (@($serial -match '^nic[1-8]="none"$').Count -ne 8 -or
        @($serial -match '^nic[1-9][0-9]*=' -notmatch '="none"$').Count -ne 0)) {
        throw 'The serial rehearsal guest has a network adapter attached.'
    }
    if (-not $Rehearsal) {
        $clientSerial = @(Invoke-G37VBox -Arguments @('showvminfo', $client, '--machinereadable'))
        if ($clientSerial -notcontains 'uartmode1="server,\\.\pipe\sentinelai-g37-client"') {
            throw 'The approved client serial endpoint is unavailable.'
        }
    }
    $output.WriteLine(($payload | ConvertTo-Json -Depth 6 -Compress))
}

function Disconnect-ApprovedGuests {
    $problems = @()
    foreach ($guest in $approved) {
        try {
            $state = @(Invoke-G37VBox -Arguments @('showvminfo', $guest.Id, '--machinereadable'))
            if ($state -notcontains ('UUID="' + $guest.Id + '"') -or
                $state -notcontains ('"SATA-ImageUUID-0-0"="' + $guest.Disk + '"')) {
                throw 'Cannot verify guest identity for link shutdown.'
            }
            if ($state -contains 'VMState="running"') {
                $activeSlots = @(foreach ($line in $state) {
                    if ($line -match '^nic([1-9][0-9]*)="(?!none")[^"]+"$') { $Matches[1] }
                })
                foreach ($slot in $activeSlots) {
                    try {
                        Invoke-G37VBox -Arguments @('controlvm', $guest.Id, "setlinkstate$slot", 'off') | Out-Null
                    } catch {
                        $problems += "Could not disconnect adapter $slot on the approved guest."
                    }
                }
                $after = @(Invoke-G37VBox -Arguments @('showvminfo', $guest.Id, '--machinereadable'))
                if ($after -notcontains 'VMState="poweroff"') {
                    if ($after -notcontains 'VMState="running"') {
                        throw 'Could not verify that the approved guest links are down.'
                    }
                    foreach ($line in $after) {
                        if ($line -match '^nic([1-9][0-9]*)="(?!none")[^"]+"$' -and
                            $after -notcontains ('cableconnected' + $Matches[1] + '="off"')) {
                            throw 'Could not verify that every approved guest link is down.'
                        }
                    }
                }
            } elseif ($state -notcontains 'VMState="poweroff"') {
                throw 'Guest state does not establish that its link is down.'
            }
        } catch {
            $problems += $_.Exception.Message
        }
    }
    if ($problems) { throw ($problems -join ' ') }
}

function Open-VerifiedPermitPipe([string]$Name, [string]$Machine) {
    $stream = [IO.Pipes.NamedPipeClientStream]::new('.', $Name, [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::Asynchronous, [Security.Principal.TokenImpersonationLevel]::Anonymous)
    try {
        $stream.Connect(2000)
        [uint32]$serverProcess = 0
        if (-not [G37NamedPipe]::GetNamedPipeServerProcessId($stream.SafePipeHandle, [ref]$serverProcess)) {
            throw 'Could not identify the dedicated serial pipe owner.'
        }
        $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $serverProcess" -OperationTimeoutSec 2
        if ($owner.ExecutablePath -ne (Join-Path (Split-Path $vbox) 'VirtualBoxVM.exe') -or
            $owner.CommandLine -notmatch ('(?i)\s--startvm\s+["{]*' + [regex]::Escape($Machine) + '(?:["}]|\s|$)')) {
            throw 'The serial pipe is not owned by the expected VirtualBox guest.'
        }
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Update-Permit($Channel) {
    $challenge = $null
    $drain = [Diagnostics.Stopwatch]::StartNew()
    for ($reads = 0; $reads -lt 128 -and $drain.ElapsedMilliseconds -lt 150; $reads++) {
        if ($null -eq $Channel.Task) {
            $Channel.Task = $Channel.Pipe.ReadAsync($Channel.Buffer, 0, $Channel.Buffer.Length)
        }
        if (-not $Channel.Task.IsCompleted -and -not $Channel.Task.Wait(5)) {
            if (-not $Channel.Pending) { break }
            continue
        }
        $count = $Channel.Task.GetAwaiter().GetResult()
        if ($count -le 0) { throw 'The dedicated G37 serial channel closed.' }
        $Channel.Task = $null
        $frames = ($Channel.Pending + [Text.Encoding]::ASCII.GetString($Channel.Buffer, 0, $count)).Split("`n")
        $Channel.Pending = $frames[-1]
        if ($Channel.Pending.Length -gt 64) { throw 'Invalid G37 guest challenge size.' }
        for ($index = 0; $index -lt $frames.Count - 1; $index++) {
            if ($frames[$index] -cnotmatch ('^G37\? ' + $Nonce + ' ([0-9a-f]{16})$')) {
                throw 'Invalid G37 guest challenge.'
            }
            $challenge = $Matches[1]
        }
    }
    if ($challenge -and $challenge -cne $Channel.Last) {
        $response = [Text.Encoding]::ASCII.GetBytes("G37 $Nonce $challenge`n")
        if (-not $Channel.Pipe.WriteAsync($response, 0, $response.Length).Wait(1000)) {
            throw 'The G37 serial permit write timed out.'
        }
        $Channel.Last = $challenge
        $output.WriteLine((@{state = 'permit_renewed'; role = $Channel.Role; observed_utc = [DateTime]::UtcNow.ToString('o')} |
            ConvertTo-Json -Compress))
    }
}

$file = $null
$output = $null
$pipe = $null
$clientPipe = $null
$failure = $null
$completed = $false
$boundaryVerified = $false
try {
    $file = [IO.FileStream]::new($Evidence, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $output = [IO.StreamWriter]::new($file, [Text.UTF8Encoding]::new($false))
    $output.AutoFlush = $true
    if (-not ('G37NamedPipe' -as [type])) {
        Add-Type @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class G37NamedPipe {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
}
'@
    }
    Write-BoundarySnapshot
    $boundaryVerified = $true
    $pipe = Open-VerifiedPermitPipe $pipeName $serialMachine
    if (-not $Rehearsal) { $clientPipe = Open-VerifiedPermitPipe $clientPipeName $client }
    $channels = @(@{ Pipe = $pipe; Role = 'sensor'; Buffer = [byte[]]::new(128); Pending = ''; Task = $null; Last = '' })
    if ($null -ne $clientPipe) {
        $channels += @{ Pipe = $clientPipe; Role = 'client'; Buffer = [byte[]]::new(128); Pending = ''; Task = $null; Last = '' }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        $iteration = $clock.ElapsedMilliseconds
        Write-BoundarySnapshot
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { break }
        if (-not $Rehearsal -and (Test-Path -LiteralPath $CompletionMarker -PathType Leaf)) {
            if ((Get-Content -Raw -LiteralPath $CompletionMarker).Trim() -cne $Nonce) {
                throw 'The pilot completion marker does not match the active run.'
            }
            if (@($channels | Where-Object { -not $_.Last }).Count) {
                throw 'Both replacement guests must establish their host permit before completion.'
            }
            $completed = $true
            break
        }
        foreach ($channel in $channels) {
            if ($clock.Elapsed.TotalSeconds -ge $Seconds) { break }
            Update-Permit $channel
        }
        $delay = 1000 - ($clock.ElapsedMilliseconds - $iteration)
        if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
    }
    if (-not $Rehearsal -and -not $completed) { throw 'G37 host supervision timed out before verified completion.' }
    if ($Rehearsal -and -not $channels[0].Last) { throw 'No guest permit was renewed during the serial rehearsal.' }
} catch {
    $failure = $_.Exception.Message
} finally {
    try {
        if ($null -ne $pipe) { $pipe.Dispose() }
        if ($null -ne $clientPipe) { $clientPipe.Dispose() }
        if (-not $Rehearsal -and $boundaryVerified) { Disconnect-ApprovedGuests }
    } catch {
        $failure = (@($failure, $_.Exception.Message) -ne $null) -join ' '
    } finally {
        if ($null -ne $output) {
            if ($failure) {
                $output.WriteLine((@{state = 'host_supervision_failed'; error = $failure} | ConvertTo-Json -Compress))
            } elseif ($Rehearsal) {
                $output.WriteLine('{"state":"serial_rehearsal_permits_stopped"}')
            } elseif ($completed) {
                $output.WriteLine('{"state":"host_supervision_completed_and_links_down"}')
            }
            $output.Dispose()
        } elseif ($null -ne $file) {
            $file.Dispose()
        }
    }
}
if ($failure) { throw $failure }
