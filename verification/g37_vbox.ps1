function Invoke-G37VBox {
    param([Parameter(Mandatory)][string[]]$Arguments)

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $child = [Diagnostics.Process]::new()
    $child.StartInfo = $start
    try {
        if (-not $child.Start()) { throw 'Could not start the VirtualBox inventory command.' }
        $output = $child.StandardOutput.ReadToEndAsync()
        $errorOutput = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit(3000)) {
            if (-not $child.HasExited) { $child.Kill() }
            throw 'VirtualBox inventory or link control timed out.'
        }
        if (-not $output.Wait(1000) -or -not $errorOutput.Wait(1000)) {
            throw 'VirtualBox command output did not close promptly.'
        }
        if ($child.ExitCode -ne 0) {
            throw "VirtualBox command failed: $($errorOutput.GetAwaiter().GetResult().Trim())"
        }
        $output.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_ }
    } finally {
        $child.Dispose()
    }
}
