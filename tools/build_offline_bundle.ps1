param(
    [Parameter(Mandatory = $true)][string]$CandidateDirectory,
    [Parameter(Mandatory = $true)][string]$ManifestPath,
    [string]$OutputDirectory,
    [string]$ArchiveName = 'pve-cli-monitor-offline-candidate.tar.gz',
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

function Assert-SafeRelativePath([string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Name)) { throw 'Manifest entry is empty.' }
    if ($Name.Contains('\') -or $Name.Contains(':')) {
        throw "Use plain forward-slash relative paths in manifest entries: $Name"
    }
    if ($Name.StartsWith('/') -or [regex]::IsMatch($Name, '^[A-Za-z]:')) {
        throw "Absolute paths are prohibited: $Name"
    }
    if ($Name -match '\p{Cc}') { throw "Control characters are prohibited: $Name" }
    $parts = $Name.Split('/')
    if ($parts.Count -eq 0 -or $parts -contains '' -or $parts -contains '.' -or $parts -contains '..') {
        throw "Empty path components and dot segments are prohibited: $Name"
    }
}

function Assert-NoLink([System.IO.FileSystemInfo]$Item) {
    if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Symbolic links, junctions, and reparse points are prohibited: $($Item.FullName)"
    }
}

function Assert-NoReparseChain([string]$Path) {
    $current = [System.IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrEmpty($current)) {
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        Assert-NoLink $item
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrEmpty($parent) -or
            [string]::Equals($parent, $current, [StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent
    }
}

function Test-PathWithin([string]$Path, [string]$Root) {
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $fullRoot = [System.IO.Path]::GetFullPath($Root)
    if (-not $fullRoot.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $fullRoot += [System.IO.Path]::DirectorySeparatorChar
    }
    return $fullPath.StartsWith($fullRoot, [StringComparison]::OrdinalIgnoreCase)
}

$scriptParent = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::Equals((Split-Path -Leaf $scriptParent), 'public-source', [StringComparison]::OrdinalIgnoreCase)) {
    $repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $scriptParent '..'))
    $expectedCandidate = $scriptParent
}
else {
    $repositoryRoot = $scriptParent
    $expectedCandidate = [System.IO.Path]::GetFullPath((Join-Path $repositoryRoot 'public-source'))
}
$expectedManifest = [System.IO.Path]::GetFullPath((Join-Path $expectedCandidate 'CANDIDATE_MANIFEST.json'))
$candidate = [System.IO.Path]::GetFullPath($CandidateDirectory)
$manifest = [System.IO.Path]::GetFullPath($ManifestPath)

if (-not [string]::Equals($candidate, $expectedCandidate, [StringComparison]::OrdinalIgnoreCase)) {
    throw "CandidateDirectory must be the fixed public-source directory: $expectedCandidate"
}
if (-not (Test-Path -LiteralPath $candidate -PathType Container)) {
    throw "Candidate directory is missing: $candidate"
}
if (-not [string]::Equals($manifest, $expectedManifest, [StringComparison]::OrdinalIgnoreCase)) {
    throw "ManifestPath must be the fixed reviewed manifest: $expectedManifest"
}
if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
    throw "Reviewed candidate manifest is missing: $manifest"
}

Assert-NoReparseChain $candidate
Assert-NoReparseChain $manifest

$expectedFiles = @(
    'LICENSE.md',
    'README.md',
    'screenshots/tty8-lan-status-field-sanitized.png',
    'PUBLIC_SAFETY.md',
    'EXCLUDED_SUMMARY.md',
    'THIRD_PARTY_NOTICES.md',
    'collector_service.py',
    'monitor.py',
    'config.example.json',
    'compose.example.json',
    'connections.example.json',
    'windows.example.json',
    'demo/windows-udp/PveUdpProbe.cs',
    'demo/windows-udp/monitor.example.json',
    'tests/test_colors.py',
    'tests/test_connections.py',
    'tests/test_dashboard.py',
    'tests/test_monitor.py',
    'tests/test_windows.py',
    'tools/build_offline_bundle.ps1'
)

try { $allow = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json -ErrorAction Stop }
catch { throw "Reviewed manifest is not valid JSON: $($_.Exception.Message)" }
if ($null -eq $allow -or $allow -isnot [System.Management.Automation.PSCustomObject]) {
    throw 'Reviewed manifest must be a JSON object.'
}
$manifestProperties = @($allow.PSObject.Properties.Name)
if ($manifestProperties.Count -ne 2 -or
    $manifestProperties -cnotcontains 'candidate_root' -or
    $manifestProperties -cnotcontains 'files') {
    throw 'Reviewed manifest must contain only candidate_root and files properties.'
}
if (-not [string]::Equals([string]$allow.candidate_root, 'public-source', [StringComparison]::Ordinal)) {
    throw 'Manifest candidate_root must be exactly public-source.'
}
if ($allow.files -isnot [System.Array] -or $allow.files.Count -ne $expectedFiles.Count) {
    throw 'Manifest files must exactly match the fixed reviewed allowlist.'
}

$entries = [System.Collections.Generic.List[string]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
for ($index = 0; $index -lt $allow.files.Count; $index++) {
    $entry = $allow.files[$index]
    if ($entry -isnot [string]) { throw 'Every manifest file entry must be a string.' }
    Assert-SafeRelativePath $entry
    if (-not $seen.Add($entry)) { throw "Duplicate manifest entry: $entry" }
    if (-not [string]::Equals($entry, $expectedFiles[$index], [StringComparison]::Ordinal)) {
        throw 'Manifest files must exactly match the fixed reviewed allowlist, in its reviewed order.'
    }

    $target = [System.IO.Path]::GetFullPath((Join-Path $candidate ($entry.Replace('/', '\'))))
    if (-not (Test-PathWithin $target $candidate)) {
        throw "Manifest entry resolves outside the audited candidate directory: $entry"
    }
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        throw "Manifest entry is missing: $entry"
    }
    Assert-NoReparseChain $target
    $entries.Add($entry) | Out-Null
}

Write-Output 'AUDITED_CANDIDATE'
Write-Output $candidate
Write-Output 'MANIFEST'
Write-Output $manifest
Write-Output 'FILES'
foreach ($entry in $entries) {
    $target = Join-Path $candidate ($entry.Replace('/', '\'))
    $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
    Write-Output "$sha  $entry"
}

if ($DryRun) { return }

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    throw 'OutputDirectory is required unless DryRun is specified.'
}
if ([System.IO.Path]::GetFileName($ArchiveName) -ne $ArchiveName -or
    $ArchiveName -notmatch '^[A-Za-z0-9_.-]+\.tar\.gz$') {
    throw 'ArchiveName must be a safe tar.gz filename.'
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$output = (Resolve-Path -LiteralPath $OutputDirectory).Path
if ([string]::Equals($output, $candidate, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-PathWithin $output $candidate)) {
    throw 'OutputDirectory must be outside the audited candidate directory.'
}
$archive = Join-Path $output $ArchiveName

& tar -czf $archive -C $candidate @($entries)
if ($LASTEXITCODE -ne 0) { throw 'tar packaging failed.' }
$archiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText(
    ($archive + '.sha256'),
    ($archiveHash + '  ' + [System.IO.Path]::GetFileName($archive) + "`n"),
    [System.Text.UTF8Encoding]::new($false))
Get-Item -LiteralPath $archive | Select-Object FullName,Length
Write-Output ('SHA256 ' + $archiveHash)
