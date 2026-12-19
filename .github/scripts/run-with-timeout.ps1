param(
    [Parameter(Mandatory = $true)]
    [int]$TimeoutSeconds,
    [Parameter(Mandatory = $true)]
    [string]$Executable,
    [string[]]$Arguments = @()
)

$process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
    Write-Error "Timed out after ${TimeoutSeconds}s: $Executable"
    & taskkill.exe /PID $process.Id /T /F | Out-Null
    exit 124
}
if ($process.ExitCode -ne 0) {
    Write-Error "Process failed with exit code $($process.ExitCode): $Executable"
    exit $process.ExitCode
}
