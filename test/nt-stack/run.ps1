# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

$ErrorActionPreference = 'Stop'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) { throw 'Visual C++ tools not found' }

$work = Join-Path $env:RUNNER_TEMP 'nt-stack'
New-Item -ItemType Directory -Force -Path $work | Out-Null
Push-Location $work
try {
    @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
cl /nologo /W4 "$PSScriptRoot\running.c" /Fe:running-x64.exe /link /STACK:1048576,4096
if errorlevel 1 exit /b 1
cl /nologo /W4 "$PSScriptRoot\suspended.c" /Fe:suspended-x64.exe /link /STACK:1048576,4096
if errorlevel 1 exit /b 1
cl /nologo /W4 "$PSScriptRoot\suspended.c" /Fe:suspended-image-2m.exe /link /STACK:2097152,4096
exit /b %errorlevel%
"@ | Set-Content -Path 'build-x64.cmd' -Encoding ascii
    cmd.exe /d /c build-x64.cmd
    if ($LASTEXITCODE -ne 0) { throw "x64 fixture build exited $LASTEXITCODE" }

    @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars32.bat"
if errorlevel 1 exit /b 1
cl /nologo /W4 "$PSScriptRoot\suspended.c" /Fe:suspended-wow64.exe /link /STACK:1048576,4096
exit /b %errorlevel%
"@ | Set-Content -Path 'build-x86.cmd' -Encoding ascii
    cmd.exe /d /c build-x86.cmd
    if ($LASTEXITCODE -ne 0) { throw "WoW64 fixture build exited $LASTEXITCODE" }

    foreach ($case in 'running-x64', 'suspended-x64', 'suspended-wow64', 'suspended-image-2m') {
        & ".\$case.exe" | Set-Content -Path "$case.txt" -Encoding utf8
        if ($LASTEXITCODE -ne 0) {
            Get-Content "$case.txt"
            throw "$case exited $LASTEXITCODE"
        }
        python "$PSScriptRoot\check.py" $case "$case.txt"
        if ($LASTEXITCODE -ne 0) { throw "$case stack assumptions failed" }
    }
} finally {
    Pop-Location
}
