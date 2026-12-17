# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
# Disposable Windows lab only. Share one generated file with the current user.
$ErrorActionPreference = "Stop"
$name = "f0" + [guid]::NewGuid().ToString("N")
$root = Join-Path ([IO.Path]::GetTempPath()) $name
$remote = "\\localhost\" + $name
$drive = 90..68 | ForEach-Object { [string][char]$_ + ":" } | Where-Object { !(Test-Path ($_ + "\")) -and !(Get-SmbMapping -LocalPath $_ -ErrorAction SilentlyContinue) } | Select-Object -First 1
if (!$drive) { throw "No free drive" }
$share = $false
$mapped = $false
New-Item -ItemType Directory -Path $root | Out-Null
$file = Join-Path $root "sample.txt"
try {
    Set-Content -LiteralPath $file -Value "fixture"
    New-SmbShare -Name $name -Path $root -ReadAccess ([Security.Principal.WindowsIdentity]::GetCurrent().Name) | Out-Null
    $share = $true
    New-SmbMapping -LocalPath $drive -RemotePath $remote -Persistent $false | Out-Null
    $mapped = $true
    if ((Get-Content -LiteralPath ($drive + "\sample.txt")) -ne "fixture") { throw "read" }
    if (!(Get-ChildItem -LiteralPath ($drive + "\"))) { throw "browse" }
    $rows = & (Join-Path $PSScriptRoot "..\ops\windows.ps1") -Source mapping
    $match = $rows | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object RemotePath -eq $remote
    if (!$match) { throw "snapshot" }
    Write-Output "PASS native browse, read and mapping snapshot"
} finally {
    try {
        if ($mapped) { Remove-SmbMapping -LocalPath $drive -Force }
    } finally {
        if ($share) { Remove-SmbShare -Name $name -Force }
        Remove-Item -LiteralPath $file -Force
        [IO.Directory]::Delete($root)
    }
}
if (Get-SmbMapping -LocalPath $drive -ErrorAction SilentlyContinue) { throw "still mapped" }
Write-Output "PASS cleanup"
