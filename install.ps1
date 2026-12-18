# Installs or removes Mustela VPN on Windows.
#
#   irm https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.ps1 | iex
#
# To pick a version, set $env:MUSTELA_VERSION = 'v1.4.0' first, or run
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.ps1))) -Version v1.4.0
#
# The installer is checked against both the release's .sha256 file and the
# digest GitHub records for the asset before it runs. Setup asks for
# administrator approval, registers the Mustela VPN service for the account
# that runs this script, and starts the app.
param(
    [string]$Version = $env:MUSTELA_VERSION,
    [switch]$Interactive,
    [switch]$Uninstall
)

& {
    param([string]$Version, [bool]$Interactive, [bool]$Uninstall)
    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest is very slow in Windows PowerShell 5.1 while it draws progress.
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = if ($env:MUSTELA_REPOSITORY) { $env:MUSTELA_REPOSITORY } else { 'UnLovedCookie/MustelaVPN' }
    $headers = @{ 'User-Agent' = 'Mustela VPN installer'; 'Accept' = 'application/vnd.github+json' }

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'install.ps1 installs the Windows version. On Linux, run: curl -fsSL https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.sh | sh'
    }
    if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') {
        throw 'Mustela VPN for Windows requires an x64 PC.'
    }
    if ([Environment]::OSVersion.Version.Build -lt 19041) {
        throw 'Mustela VPN requires Windows 10 version 2004 or later.'
    }

    if ($Uninstall) {
        # Inno Setup appends _is1 to the AppId in packaging/windows/mustela.iss.
        $keyPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6F1E1A4E-5B0C-4C2E-9A51-52757374564E}_is1'
        $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        try {
            $entry = $registry.OpenSubKey($keyPath)
            if (-not $entry) {
                Write-Host 'Mustela VPN is not installed through Setup.'
                return
            }
            try {
                $command = [string]$entry.GetValue('UninstallString')
            } finally {
                $entry.Dispose()
            }
        } finally {
            $registry.Dispose()
        }
        if ($command -match '^"([A-Za-z]:\\[^"]+\\unins\d{3}\.exe)"$') {
            $uninstaller = $Matches[1]
        } else {
            throw 'Cannot identify the registered Mustela VPN uninstaller.'
        }
        if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
            throw 'The registered Mustela VPN uninstaller is missing.'
        }
        $process = Start-Process -FilePath $uninstaller -ArgumentList '/NORESTART' -Wait -PassThru
        if ($process.ExitCode -ne 0) {
            throw "Mustela VPN uninstaller exited with code $($process.ExitCode)."
        }
        return
    }

    if ($Version) {
        $tag = if ($Version -match '^v') { $Version } else { "v$Version" }
        if ($tag -notmatch '^v\d{1,9}\.\d{1,9}\.\d{1,9}$') { throw "Invalid Mustela VPN version: $Version" }
        $uri = "https://api.github.com/repos/$repo/releases/tags/$tag"
    } else {
        $uri = "https://api.github.com/repos/$repo/releases/latest"
    }
    $release = Invoke-RestMethod -Uri $uri -Headers $headers -UseBasicParsing
    $tag = $release.tag_name
    if ($tag -notmatch '^v\d{1,9}\.\d{1,9}\.\d{1,9}$') { throw "Unexpected Mustela VPN release tag: $tag" }

    $name = "MustelaVPN-$($tag.Substring(1))-windows-x64.exe"
    $asset = $release.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
    $sums = $release.assets | Where-Object { $_.name -eq "$name.sha256" } | Select-Object -First 1
    if (-not $asset -or -not $sums) { throw "Mustela VPN $tag has no Windows installer." }

    $work = Join-Path ([IO.Path]::GetTempPath()) ("mustela-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $installer = Join-Path $work $name
        Write-Host "Downloading Mustela VPN $tag"
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $installer -Headers @{ 'User-Agent' = $headers['User-Agent'] } -UseBasicParsing
        $sumFile = Invoke-WebRequest -Uri $sums.browser_download_url -Headers @{ 'User-Agent' = $headers['User-Agent'] } -UseBasicParsing
        $sumText = if ($sumFile.Content -is [byte[]]) { [Text.Encoding]::ASCII.GetString($sumFile.Content) } else { [string]$sumFile.Content }
        $expected = ($sumText.Trim() -split '\s+')[0].ToLowerInvariant()
        if ($expected -notmatch '^[0-9a-f]{64}$') { throw "Invalid checksum file for $name." }
        $actual = (Get-FileHash -Path $installer -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "Checksum mismatch for $name. Nothing was installed." }
        # GitHub records its own digest for each uploaded asset.
        if ($asset.digest -and $asset.digest -ne "sha256:$actual") { throw "GitHub's digest for $name does not match. Nothing was installed." }
        Write-Host 'Checksum verified.'

        Write-Host 'Running Setup. Approve the administrator prompt to install the Mustela VPN service.'
        # Setup elevates itself and authorizes the signed-in account for the service.
        $arguments = if ($Interactive) { @() } else { @('/SP-', '/SILENT', '/NORESTART') }
        $process = if ($arguments.Count) { Start-Process -FilePath $installer -ArgumentList $arguments -Wait -PassThru } else { Start-Process -FilePath $installer -Wait -PassThru }
        if ($process.ExitCode -ne 0) { throw "Mustela VPN Setup exited with code $($process.ExitCode)." }
        Write-Host "Installed Mustela VPN $tag."
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
} $Version $Interactive.IsPresent $Uninstall.IsPresent
