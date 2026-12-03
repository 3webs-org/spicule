# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later

param(
    [Parameter(Mandatory = $true)][string] $Executable,
    [switch] $RequireConsole
)

$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class SpiculePrivateConsole {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct StartupInfo {
        public uint Size;
        public string Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public ushort ShowWindow, ReservedSize;
        public IntPtr ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ProcessInfo {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern bool CreateProcessW(string app, StringBuilder command,
        IntPtr processAttrs, IntPtr threadAttrs, bool inheritHandles,
        uint flags, IntPtr environment, string cwd,
        ref StartupInfo startup, out ProcessInfo process);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr handle, uint millis);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(IntPtr process, out uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(IntPtr process, uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@

$logDir = Join-Path ([System.IO.Path]::GetTempPath()) ('spicule-console-' + [Guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $logDir
$failed = $false

foreach ($mode in @('select', 'canonical')) {
    $log = Join-Path $logDir "$mode.txt"
    $command = [Text.StringBuilder]::new(('"{0}" {1} "{2}"' -f $exe, $mode, $log))
    $startup = [SpiculePrivateConsole+StartupInfo]::new()
    $startup.Size = [Runtime.InteropServices.Marshal]::SizeOf(
        [type][SpiculePrivateConsole+StartupInfo])
    $process = [SpiculePrivateConsole+ProcessInfo]::new()

    # CREATE_NEW_CONSOLE. Win32 supplies the child's own console stdin.
    if (![SpiculePrivateConsole]::CreateProcessW($exe, $command,
            [IntPtr]::Zero, [IntPtr]::Zero, $false, 0x10,
            [IntPtr]::Zero, $logDir, [ref] $startup, [ref] $process)) {
        $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "CreateProcessW(CREATE_NEW_CONSOLE) failed with Win32 error $errorCode"
    }
    try {
        $wait = [SpiculePrivateConsole]::WaitForSingleObject($process.Process, 20000)
        if ($wait -ne 0) {
            # This handle refers only to the child just created above.
            $null = [SpiculePrivateConsole]::TerminateProcess($process.Process, 124)
            $null = [SpiculePrivateConsole]::WaitForSingleObject($process.Process, 5000)
            $failed = $true
            Write-Output "$mode wait status $wait"
        } else {
            [uint32] $exitCode = 0
            if (![SpiculePrivateConsole]::GetExitCodeProcess($process.Process, [ref] $exitCode)) {
                throw 'GetExitCodeProcess failed'
            }
            Write-Output "$mode child exit $exitCode"
            if ($exitCode -eq 77) {
                Write-Warning "$mode could not use an isolated native console"
                if ($RequireConsole) { $failed = $true }
            } elseif ($exitCode -ne 0) {
                $failed = $true
            }
        }
        if (Test-Path -LiteralPath $log) {
            Get-Content -LiteralPath $log
        }
    } finally {
        $null = [SpiculePrivateConsole]::CloseHandle($process.Thread)
        $null = [SpiculePrivateConsole]::CloseHandle($process.Process)
    }
}
Write-Output "Console diagnostic logs in $logDir"
if ($failed) { exit 1 }
