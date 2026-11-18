# Freeze or unfreeze a game's process (runtime_game_pause, and input sent in steps), so the game
# stands still while it's looked at and the next inputs are chosen. The request arrives as UTF-8
# JSON on standard input: {"pid":1234,"suspend":true}. Prints {"ok":true} or {"ok":false,"error":"…"}.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace CraftAnything {
public static class Freeze {
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
  [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);
  // PROCESS_SUSPEND_RESUME
  public static string Set(int pid, bool suspend) {
    IntPtr h = OpenProcess(0x0800, false, pid);
    if (h == IntPtr.Zero) return "can't open process " + pid + " (error " + Marshal.GetLastWin32Error() + ")";
    try {
      int status = suspend ? NtSuspendProcess(h) : NtResumeProcess(h);
      return status == 0 ? null : "status 0x" + status.ToString("X8");
    } finally { CloseHandle(h); }
  }
}
}
'@
$stdin = New-Object System.IO.MemoryStream
[Console]::OpenStandardInput().CopyTo($stdin)
$req = [Text.Encoding]::UTF8.GetString($stdin.ToArray()) | ConvertFrom-Json
$err = [CraftAnything.Freeze]::Set([int]$req.pid, [bool]$req.suspend)
if ($err) { @{ ok = $false; error = $err } | ConvertTo-Json -Compress } else { @{ ok = $true } | ConvertTo-Json -Compress }
