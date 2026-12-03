# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

$ErrorActionPreference = 'Stop'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) { throw 'Visual C++ tools not found' }

$scratch = Join-Path ([IO.Path]::GetTempPath()) "spicule-nt-readonly-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $scratch | Out-Null
Push-Location $scratch
try {
    @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1
cl /nologo /W4 "$PSScriptRoot\nt-readonly-control.c" /Fe:nt-readonly-control.exe
exit /b %errorlevel%
"@ | Set-Content -Path build.cmd -Encoding ascii

    cmd.exe /d /c build.cmd
    if ($LASTEXITCODE -ne 0) { throw "NT readonly fixture build exited $LASTEXITCODE" }

    $probePath = Join-Path $scratch 'readonly.tmp'
    .\nt-readonly-control.exe $probePath | Tee-Object -FilePath readonly.txt
    if ($LASTEXITCODE -ne 0) { throw "NT readonly fixture exited $LASTEXITCODE" }

    python (Join-Path $PSScriptRoot 'check-nt-readonly.py') readonly.txt
    if ($LASTEXITCODE -ne 0) { throw "NT readonly assertions exited $LASTEXITCODE" }
} finally {
    Pop-Location
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
