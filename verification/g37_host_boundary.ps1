[CmdletBinding(DefaultParameterSetName='Manifest')]
param(
    [Parameter(Mandatory, ParameterSetName='Manifest')][string]$Manifest,
    [Parameter(Mandatory, ParameterSetName='Snapshot')][psobject]$Snapshot,
    [Parameter(Mandatory)][ValidateSet('Offline', 'Live')][string]$Mode
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'g37_vbox.ps1')
$network = 'sentinelai-g26-intnet'
$run = if ($PSCmdlet.ParameterSetName -eq 'Snapshot') { $Snapshot } else {
    Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
}
$sensor = ([guid]$run.pilot_candidate.virtualbox_uuid).ToString()
$client = ([guid]$run.client.virtualbox_uuid).ToString()
$sensorDisk = ([guid]$run.pilot_candidate.disk_uuid).ToString()
$clientDisk = ([guid]$run.client.disk_uuid).ToString()
if ($sensor -eq $client -or $sensor -eq [guid]::Empty.ToString() -or $client -eq [guid]::Empty.ToString()) {
    throw 'The G37 manifest must identify two distinct replacement guests.'
}
if ($sensorDisk -eq $clientDisk -or $sensorDisk -eq [guid]::Empty.ToString() -or $clientDisk -eq [guid]::Empty.ToString()) {
    throw 'The G37 manifest must identify distinct standalone guest disks.'
}

function Read-VirtualMachine([string]$Identity) {
    $output = @(Invoke-G37VBox -Arguments @('showvminfo', $Identity, '--machinereadable'))
    $settings = @{}
    foreach ($line in $output) {
        if ($line -match '^"?([^"=]+)"?=(.*)$') {
            $settings[$Matches[1]] = $Matches[2].Trim('"')
        }
    }
    return $settings
}

$inventory = foreach ($entry in @(
    @{ role = 'sensor'; id = $sensor; disk = $sensorDisk; mac = '080027A13710' },
    @{ role = 'client'; id = $client; disk = $clientDisk; mac = '080027A13720' }
)) {
    $settings = Read-VirtualMachine $entry.id
    $state = if ($Mode -eq 'Live') { 'running' } else { 'poweroff' }
    if ($settings.UUID -ne $entry.id -or $settings.VMState -ne $state -or
        $settings['SATA-ImageUUID-0-0'] -ne $entry.disk) {
        throw "Unexpected machine, disk or power state for the $($entry.role)."
    }
    if ($entry.role -eq 'sensor' -and ($settings.cpus -ne '1' -or $settings.memory -ne '2048')) {
        throw 'Unexpected pilot sensor CPU or memory allocation.'
    }
    foreach ($slot in 1..8) {
        $expected = if ($Mode -eq 'Live' -and $slot -eq 1) { 'intnet' } else { 'none' }
        if ($settings["nic$slot"] -ne $expected) {
            throw "Unexpected adapter $slot on the $($entry.role)."
        }
    }
    foreach ($key in @($settings.Keys -match '^nic(?:[9]|[1-9][0-9]+)$')) {
        if ($settings[$key] -ne 'none') { throw "Unexpected extra adapter on the $($entry.role)." }
    }
    if ($Mode -eq 'Live' -and ($settings.intnet1 -ne $network -or $settings.cableconnected1 -ne 'on' -or
        $settings.macaddress1 -ne $entry.mac)) {
        throw "The $($entry.role) does not have a live link on the approved isolated network."
    }
    if ($Mode -eq 'Live') {
        # VirtualBox omits the policy from its machine-readable report.
        $details = @(Invoke-G37VBox -Arguments @('showvminfo', $entry.id))
        $adapter = @($details -cmatch '^NIC\s+1:')
        if ($adapter.Count -ne 1 -or $adapter[0] -cnotmatch ', Promisc Policy: deny,') {
            throw "Could not verify VirtualBox denies promiscuous forwarding for the $($entry.role)."
        }
    }
    if ($settings.clipboard -ne 'disabled' -or $settings.draganddrop -ne 'disabled' -or
        @($settings.Keys -like 'SharedFolderName*').Count -ne 0) {
        throw "Unexpected shared host access on the $($entry.role)."
    }
    [pscustomobject]@{
        role = $entry.role
        id = $entry.id
        disk = $entry.disk
        state = $state
        adapters = @(foreach ($slot in 1..8) { $settings["nic$slot"] })
        internal_network = if ($Mode -eq 'Live') { $network } else { $null }
        lab_mac = if ($Mode -eq 'Live') { $entry.mac } else { $null }
        promiscuous_forwarding = if ($Mode -eq 'Live') { 'deny' } else { $null }
    }
}

$running = @(Invoke-G37VBox -Arguments @('list', 'runningvms'))
foreach ($line in $running) {
    if ($line -notmatch '\{([0-9a-f-]{36})\}$') { throw 'Unrecognized VirtualBox inventory output.' }
    $id = $Matches[1]
    if ($id -in @($sensor, $client)) { continue }
    $other = Read-VirtualMachine $id
    foreach ($key in @($other.Keys -match '^nic[1-9][0-9]*$')) {
        $slot = $key.Substring(3)
        if ($other[$key] -eq 'intnet' -and $other["intnet$slot"] -eq $network) {
            throw 'Another running guest is attached to the approved pilot network.'
        }
    }
}
if ($Mode -eq 'Live') {
    foreach ($kind in @('dhcpservers', 'natnets')) {
        $services = @(Invoke-G37VBox -Arguments @('list', $kind))
        if (@($services -match ('^(?:NetworkName|Name):\s*' + [regex]::Escape($network) + '\s*$')).Count) {
            throw 'A VirtualBox DHCP or NAT service is configured on the approved pilot network.'
        }
    }
}

[pscustomobject]@{
    mode = $Mode
    observed_utc = [DateTime]::UtcNow.ToString('o')
    guests = @($inventory)
} | ConvertTo-Json -Depth 6
