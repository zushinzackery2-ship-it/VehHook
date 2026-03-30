$ErrorActionPreference = 'Stop'

$repos = @(
    @{
        Name = 'winhookupp'
        Url = 'https://github.com/leo4048111/winhookupp.git'
    },
    @{
        Name = 'HardwareBPsHook'
        Url = 'https://github.com/Noah-VX/HardwareBPsHook.git'
    },
    @{
        Name = 'hwbp4mw'
        Url = 'https://github.com/rad9800/hwbp4mw.git'
    },
    @{
        Name = 'Ebyte-Syscalls'
        Url = 'https://github.com/EvilBytecode/Ebyte-Syscalls.git'
    }
)

$refDirectory = Join-Path $PSScriptRoot 'REF'
New-Item -ItemType Directory -Force -Path $refDirectory | Out-Null

foreach ($repo in $repos)
{
    $targetDirectory = Join-Path $refDirectory $repo.Name

    if (Test-Path (Join-Path $targetDirectory '.git'))
    {
        Write-Host "[skip] $($repo.Name) already exists."
        continue
    }

    $cloned = $false

    for ($attempt = 1; $attempt -le 5; $attempt++)
    {
        if (Test-Path $targetDirectory)
        {
            Remove-Item -Recurse -Force $targetDirectory
        }

        Write-Host "[try $attempt/5] cloning $($repo.Name) ..."
        & git -c http.sslBackend=openssl clone --depth 1 $repo.Url $targetDirectory

        if ($LASTEXITCODE -eq 0 -and (Test-Path (Join-Path $targetDirectory '.git')))
        {
            $cloned = $true
            break
        }

        Write-Host "[retry] clone failed for $($repo.Name), waiting before retry..."
        Start-Sleep -Seconds 2
    }

    if (-not $cloned)
    {
        throw "Failed to clone $($repo.Name) after multiple attempts."
    }
}

Write-Host 'All reference repositories are ready.'
