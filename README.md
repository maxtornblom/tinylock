# tinylock

Tiny Windows lock screen that sits in the system tray. Plain C (Win32), no C runtime, about 21 KB.

## Use

- Start `lock.exe`. The first run asks you to set a password.
- Double-click the padlock in the tray to lock, or right-click for Lock / Change password / Exit.
- `lock.exe --lock` locks right away.

While locked, every monitor is covered and only the keys needed to type a password get through.

## Build

Needs [Zig](https://ziglang.org) (`winget install zig.zig`) on PATH.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

## Autostart

```powershell
Set-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name TinyLock -Value "`"$PWD\lock.exe`""
```

## Limits

This is a convenience lock, not a security boundary.

- Ctrl+Alt+Del cannot be blocked by a normal app.
- Anyone who can end the process or restart the PC gets past it.

The password is stored as a salted PBKDF2 hash in `%APPDATA%\lock\pw.dat`. Forgot it? Delete that file and start the app again.
