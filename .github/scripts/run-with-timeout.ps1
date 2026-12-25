param(
    [Parameter(Mandatory = $true)]
    [int]$TimeoutSeconds,
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [string[]]$Arguments = @()
)

$startProcessParams = @{
    FilePath = $Executable
    PassThru = $true
    NoNewWindow = $true
}
if ($Arguments.Count -gt 0) {
    $startProcessParams.ArgumentList = $Arguments
}

try {
    $process = Start-Process @startProcessParams -ErrorAction Stop
} catch {
    Write-Error "Unable to start process '$Executable': $($_.Exception.Message)"
    exit 1
}
if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
    Write-Error "Timed out after ${TimeoutSeconds}s: $Executable"
    & taskkill.exe /PID $process.Id /T /F | Out-Null
    exit 124
}

$process.Refresh()
if ($null -eq $process.ExitCode) {
    Write-Error "Unable to determine exit code for process: $Executable"
    exit 1
}
if ($process.ExitCode -ne 0) {
    Write-Error "Process failed with exit code $($process.ExitCode): $Executable"
    exit $process.ExitCode
}
