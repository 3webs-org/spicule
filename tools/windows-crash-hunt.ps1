# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later
#
# windows-crash-hunt.ps1 ROOT ARCH ATTEMPTS TEST...: run each test binary
# under cdb up to ATTEMPTS times, following child processes, and print the
# exception record, registers and stack of the first unhandled exception.
# First-chance access violations are ignored: the signal tests raise them
# on purpose. A run still going after 90 seconds is a hang: every thread
# of every process running from ROOT (the test and any child it started)
# is dumped instead.
param(
	[string]$Root,
	[string]$Arch,
	[int]$Attempts,
	[string[]]$Tests
)
$dbgArch = @{ i386 = 'x86'; x86_64 = 'x64'; aarch64 = 'arm64' }[$Arch]
$cdb = "${env:ProgramFiles(x86)}\Windows Kits\10\Debuggers\$dbgArch\cdb.exe"
if (-not (Test-Path $cdb)) { Write-Host "no cdb at $cdb"; exit 0 }
$report = 'sxd av; sxd gp; sxd ch; sxd sov; sxi ibp; g; .lastevent; .exr -1; .ecxr; r; kv 40; !teb; lm; q'
$artifactRoot = (Resolve-Path -LiteralPath $Root).Path
$artifactPrefix = $artifactRoot.TrimEnd('\') + '\'
foreach ($t in $Tests) {
	$exe = Get-ChildItem -Recurse -Filter $t -LiteralPath $artifactRoot | Select-Object -First 1
	if (-not $exe) { Write-Host "=== $t not found"; continue }
	for ($i = 1; $i -le $Attempts; $i++) {
		$log = Join-Path $env:RUNNER_TEMP "hunt-$t-$i.log"
		$work = Join-Path $env:RUNNER_TEMP ("hunt-work-" + [Guid]::NewGuid().ToString("N"))
		New-Item -ItemType Directory -Path $work | Out-Null
		$p = Start-Process -FilePath $cdb -WorkingDirectory $work -PassThru -NoNewWindow -RedirectStandardOutput $log `
			-ArgumentList @('-o', '-G', '-lines', '-c', "`"$report`"", "`"$($exe.FullName)`"")
		if (-not $p.WaitForExit(90000)) {
			Write-Host "=== $t hung on attempt $i"
			$stuck = Get-Process | Where-Object {
				$_.Path -and $_.Path.StartsWith($artifactPrefix, [StringComparison]::OrdinalIgnoreCase)
			}
			foreach ($proc in $stuck) {
				Write-Host "--- pid $($proc.Id) $($proc.Path)"
				& $cdb -pv -p $proc.Id -c '~*kv 30; q' 2>&1 | Out-String | Write-Host
			}
			Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
			$stuck | Stop-Process -Force -ErrorAction SilentlyContinue
			break
		}
		Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
		$out = Get-Content -Raw $log
		if ($out -match 'Last event: .*(second chance|Access violation|Guard page|Stack overflow)') {
			Write-Host "=== $t crashed on attempt $i"; Write-Host $out; break
		}
		if ($i -eq $Attempts) { Write-Host "=== ${t}: no crash or hang in $Attempts attempts" }
	}
}
