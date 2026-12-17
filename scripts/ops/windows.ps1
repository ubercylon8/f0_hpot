# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
param([ValidateSet("mapping","smb")][string]$Source = "mapping", [int]$Minutes = 60)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$now = [DateTime]::UtcNow
if ($Source -eq "mapping") {
    Get-SmbMapping | Where-Object { $_.Status -eq "OK" -and $_.LocalPath } | ForEach-Object {
        @{Computer=$env:COMPUTERNAME; TimeCreated=$now.ToString("o"); Status="OK"; LocalPath=$_.LocalPath; RemotePath=$_.RemotePath} | ConvertTo-Json -Compress
    }
} else {
    if ($Minutes -lt 1 -or $Minutes -gt 1440) { throw "Invalid window" }
    $query = @{LogName="Security"; Id=5140; StartTime=$now.AddMinutes(-$Minutes); EndTime=$now}
    try {
        Get-WinEvent -FilterHashtable $query | Where-Object { $_.Keywords -band 0x0020000000000000 } | ForEach-Object {
            $values = @{}
            ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $values[$_.Name] = $_.'#text' }
            @{Computer=$env:COMPUTERNAME; EventID=5140; Success=$true; ShareName=$values.ShareName; IpAddress=$values.IpAddress; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString("o")} | ConvertTo-Json -Compress
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") { throw }
    }
}
