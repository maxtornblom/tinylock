# needs zig (winget install zig.zig). No C runtime, tiny exe.
Set-Location $PSScriptRoot
$lib = ((zig env | Out-String) | Select-String 'lib_dir = "(.+?)"').Matches[0].Groups[1].Value -replace '\\\\', '\'
zig cc -target x86_64-windows-gnu -Os -s -nostdlib -isystem "$lib\libc\include\any-windows-any" `
  -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables `
  "-Wl,--entry=entry" "-Wl,--subsystem,windows" -o lock.exe lock.c lock.rc `
  -lkernel32 -luser32 -lgdi32 -ladvapi32 -lshell32 -lbcrypt -lcrypt32
Remove-Item lock.pdb, lock.lib, lock.res -ErrorAction SilentlyContinue
