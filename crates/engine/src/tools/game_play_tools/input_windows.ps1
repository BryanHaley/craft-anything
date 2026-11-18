# Play a game window: bring it to the front, then send keys (as scan codes, which DirectInput
# games read), text, mouse moves and clicks, in order, with timed holds and waits. Used by
# runtime_game_input_send on Windows. The request arrives as UTF-8 JSON on standard input, so
# nothing from it is ever part of this script:
#   {"hwnd":1234,"x":10,"y":20,"guard":true,"steps":[
#     {"kind":"key","keys":[{"vk":37,"ext":true}],"hold_ms":200},
#     {"kind":"text","text":"abc"},
#     {"kind":"move","x":100,"y":50},
#     {"kind":"click","x":100,"y":50,"button":"left","hold_ms":60,"count":1},
#     {"kind":"wait","ms":500}]}
# x and y are the window's top-left on the screen; step positions are relative to it.
# With guard on, it stops before or during any step when the window isn't in front any more or the
# mouse isn't where this script left it (the person took over), and lets go of every key it holds.
# A game that lets go of the front itself (a new window, a change of screen mode), with no key or
# click from the person since our own last input, is brought back to the front instead.
# Prints {"done":n,"stopped":null|"not_in_front"|"lost_focus"|"game_closed"|"person_moved_mouse","at_step":i}.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace CraftAnything {
public static class Play {
  [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Explicit)] public struct UNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
  [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public UNION u; }
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
  [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int size);
  [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint mapType);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h, uint flags);
  [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] static extern bool BringWindowToTop(IntPtr h);
  [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr pid);
  [DllImport("user32.dll", EntryPoint = "GetWindowThreadProcessId")] static extern uint WindowPid(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern short VkKeyScan(char ch);
  [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
  [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO info);
  [DllImport("kernel32.dll")] static extern uint GetTickCount();
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr h);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
  delegate bool EnumProc(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr p);

  // When this script last sent input (GetTickCount).
  static uint ours = GetTickCount();

  // Someone sent keyboard or mouse input since ours (with a little slack for our own to land).
  public static bool PersonActed() {
    var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf(typeof(LASTINPUTINFO)) };
    if (!GetLastInputInfo(ref info)) return true;
    return unchecked((int)(info.dwTime - ours)) > 150;
  }

  // The game's largest visible top-level window, or zero.
  public static IntPtr GameWindow() {
    IntPtr best = IntPtr.Zero;
    long area = 0;
    EnumWindows((w, p) => {
      uint pid;
      WindowPid(w, out pid);
      RECT r;
      if (pid == GamePid && IsWindowVisible(w) && GetWindowRect(w, out r)) {
        long a = (long)(r.R - r.L) * (long)(r.B - r.T);
        if (a > area) { area = a; best = w; }
      }
      return true;
    }, IntPtr.Zero);
    return best;
  }

  // The window still exists.
  public static bool Alive(IntPtr h) { return IsWindow(h); }
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);

  // The window in front now, as "title" and its process id, for saying what interrupted.
  public static string FrontTitle() {
    var s = new System.Text.StringBuilder(256);
    GetWindowText(GetForegroundWindow(), s, 256);
    return s.ToString();
  }
  public static uint FrontPid() {
    uint pid;
    WindowPid(GetForegroundWindow(), out pid);
    return pid;
  }
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] static extern bool AttachThreadInput(uint a, uint b, bool attach);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();

  const uint KEYUP = 0x2, SCANCODE = 0x8, EXTENDED = 0x1, UNICODE = 0x4;

  static void Send(INPUT i) { SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT))); ours = GetTickCount(); }

  public static void Key(ushort vk, bool ext, bool up) {
    var i = new INPUT { type = 1 };
    i.u.ki.wScan = (ushort)MapVirtualKey(vk, 0);
    i.u.ki.dwFlags = SCANCODE | (ext ? EXTENDED : 0) | (up ? KEYUP : 0);
    Send(i);
  }

  // A character as the keys that type it (Shift for capitals), which games that read key presses
  // see; one no key types is sent as itself.
  public static void Char(char c) {
    short scan = VkKeyScan(c);
    if (scan != -1 && (scan & 0x600) == 0) {
      bool shift = (scan & 0x100) != 0;
      ushort vk = (ushort)(scan & 0xFF);
      if (shift) Key(0x10, false, false);
      Key(vk, false, false);
      Key(vk, false, true);
      if (shift) Key(0x10, false, true);
      return;
    }
    foreach (bool up in new[] { false, true }) {
      var i = new INPUT { type = 1 };
      i.u.ki.wScan = c;
      i.u.ki.dwFlags = UNICODE | (up ? KEYUP : 0);
      Send(i);
    }
  }

  // Button: 0 left, 1 right, 2 middle.
  public static void Button(int b, bool up) {
    uint[] down = { 0x2, 0x8, 0x20 }; uint[] rel = { 0x4, 0x10, 0x40 };
    var i = new INPUT { type = 0 };
    i.u.mi.dwFlags = up ? rel[b] : down[b];
    Send(i);
  }

  // The window in front is this one, or another of the game's own (a game may open its play
  // window after its first one, or put a child window in front).
  public static uint GamePid;
  public static bool InFront(IntPtr h) {
    IntPtr f = GetForegroundWindow();
    if (f == h || GetAncestor(f, 2) == h || GetAncestor(h, 2) == f) return true;
    uint pid;
    WindowPid(f, out pid);
    return GamePid != 0 && pid == GamePid;
  }

  public static bool Front(IntPtr h) {
    if (IsIconic(h)) ShowWindow(h, 9);
    if (InFront(h)) return true;
    uint mine = GetCurrentThreadId();
    uint theirs = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero);
    bool attached = theirs != 0 && theirs != mine && AttachThreadInput(mine, theirs, true);
    BringWindowToTop(h);
    SetForegroundWindow(h);
    if (attached) AttachThreadInput(mine, theirs, false);
    return InFront(h);
  }
}
}
'@
[CraftAnything.Play]::SetProcessDPIAware() | Out-Null
$stdin = New-Object System.IO.MemoryStream
[Console]::OpenStandardInput().CopyTo($stdin)
$req = [Text.Encoding]::UTF8.GetString($stdin.ToArray()) | ConvertFrom-Json
$h = [IntPtr][long]$req.hwnd
$ox = [int]$req.x
$oy = [int]$req.y
$guard = [bool]$req.guard
[CraftAnything.Play]::GamePid = [uint32]$req.pid
$P = [CraftAnything.Play]
$held = New-Object System.Collections.ArrayList
$script:expect = $null

function Here { $pt = New-Object CraftAnything.Play+POINT; [void]$P::GetCursorPos([ref]$pt); $pt }

# The game let go of the front with nobody touching anything: bring it (or the window it moved to)
# back, for up to 2 s. True when it's in front again.
function Retake {
  for ($t = 0; $t -lt 40; $t++) {
    if ($P::PersonActed()) { return $false }
    if ($P::InFront($h)) { return $true }
    $g = if ($P::Alive($h)) { $h } else { $P::GameWindow() }
    if ($g -ne [IntPtr]::Zero -and $P::Front($g)) {
      $script:h = $g
      return $true
    }
    Start-Sleep -Milliseconds 50
  }
  return $false
}

# Why to stop now, or $null.
function Check {
  if (-not $guard) { return $null }
  if (-not $P::InFront($h)) {
    if (-not $P::Alive($h) -and $P::GameWindow() -eq [IntPtr]::Zero) { return 'game_closed' }
    if ($P::PersonActed() -or -not (Retake)) { return 'lost_focus' }
  }
  $pt = Here
  if ([Math]::Abs($pt.X - $script:expect.X) -gt 3 -or [Math]::Abs($pt.Y - $script:expect.Y) -gt 3) { return 'person_moved_mouse' }
  return $null
}

# Wait, checking every 25 ms; the reason it had to stop, or $null.
function Hold([int]$ms) {
  $until = [DateTime]::UtcNow.AddMilliseconds($ms)
  while ([DateTime]::UtcNow -lt $until) {
    $why = Check
    if ($why) { return $why }
    Start-Sleep -Milliseconds ([Math]::Min(25, [Math]::Max(1, ($until - [DateTime]::UtcNow).TotalMilliseconds)))
  }
  return $null
}

function MoveTo($x, $y) {
  [void]$P::SetCursorPos($ox + [int]$x, $oy + [int]$y)
  $script:expect = Here
}

function Release {
  for ($i = $held.Count - 1; $i -ge 0; $i--) { $k = $held[$i]; $P::Key([uint16]$k.vk, [bool]$k.ext, $true) }
  $held.Clear()
}

$done = 0
$stopped = $null
try {
  if (-not $P::Front($h)) {
    $stopped = 'not_in_front'
  } else {
    $script:expect = Here
    Start-Sleep -Milliseconds 100
    $i = 0
    foreach ($s in $req.steps) {
      $stopped = Check
      if ($stopped) { break }
      switch ($s.kind) {
        'key' {
          foreach ($k in $s.keys) { $P::Key([uint16]$k.vk, [bool]$k.ext, $false); [void]$held.Add($k) }
          $stopped = Hold ([int]$s.hold_ms)
          Release
        }
        'text' {
          foreach ($c in ([string]$s.text).ToCharArray()) {
            $P::Char($c)
            $stopped = Hold 15
            if ($stopped) { break }
          }
        }
        'move' { MoveTo $s.x $s.y }
        'click' {
          MoveTo $s.x $s.y
          $b = switch ($s.button) { 'right' { 1 } 'middle' { 2 } default { 0 } }
          for ($n = 0; $n -lt [Math]::Max(1, [int]$s.count); $n++) {
            $P::Button($b, $false)
            $stopped = Hold ([Math]::Max(10, [int]$s.hold_ms))
            $P::Button($b, $true)
            if ($stopped) { break }
            if ($n + 1 -lt [int]$s.count) { $stopped = Hold 60; if ($stopped) { break } }
          }
        }
        'wait' { $stopped = Hold ([int]$s.ms) }
      }
      if ($stopped) { break }
      $i++
      $done = $i
    }
  }
} finally {
  Release
}
# What came to the front when it stopped: its title and program, so the cause can be named.
$front = $null
if ($stopped) {
  $fp = $P::FrontPid()
  $name = try { (Get-Process -Id $fp -ErrorAction Stop).ProcessName } catch { "process $fp" }
  $front = @{ title = $P::FrontTitle(); program = $name }
}
@{ done = $done; stopped = $stopped; at_step = $(if ($stopped) { $done } else { $null }); front = $front } | ConvertTo-Json -Compress
