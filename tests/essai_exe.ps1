# Test of dist\voisin-malin.exe the way a person uses it: double-click, window, closing. Saves screenshots.
$ErrorActionPreference = 'Stop'
$bad = 0
function Check($name, $ok, $detail) { if ($ok) { "OK    $name  $detail" } else { "FAIL  $name  $detail"; $script:bad++ } }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
  public struct Rect { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
}
'@
try { Set-DisplayResolution -Width 1920 -Height 1080 -Force | Out-Null } catch { "INFO  screen: $_" }
$exe = (Resolve-Path dist\voisin-malin.exe).Path
$env:PATH = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0'      # without Python
Get-ChildItem env: | Where-Object Name -like 'python*' | ForEach-Object { Remove-Item "env:$($_.Name)" }

Check 'version' ((& $exe --version | Out-String) -match '\d+\.\d+\.\d+') (& $exe --version)

# Without administrator rights: a clear message, not a raw error
$out = "$env:PUBLIC\essai.txt"
Copy-Item $exe "$env:PUBLIC\vm.exe"
runas /trustlevel:0x20000 "cmd /c $env:PUBLIC\vm.exe capture --authorized --count 1 > $out 2>&1" | ForEach-Object { "INFO  runas: $_" }
foreach ($i in 1..30) { Start-Sleep 1; if ((Test-Path $out) -and (Get-Item $out).Length -gt 20) { break } }
$text = if (Test-Path $out) { Get-Content $out -Raw } else { '' }
Check 'clear message without rights' ($text -match "administrator" -and $text -notmatch 'Traceback') $text
$text = (& $exe scan 2>&1 | Out-String)
Check 'consent asked on the command line' ($text -match '--authorized') $text.Trim()

# At first launch, the consent question dims the background and nothing needs a check:
# red is measured on the demo only.
function Window($argsList, $image, $minRed) {
  if ($argsList) { Start-Process $exe -ArgumentList $argsList } else { Start-Process $exe }
  $win = $null
  foreach ($i in 1..60) {
    Start-Sleep 1
    $win = Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like 'Voisin Malin*' } | Select-Object -First 1
    if ($win) { break }
  }
  Check "window open ($image)" ($null -ne $win)
  Start-Sleep 5
  # The picture of the app's own window: Windows 11 opens its Start menu or a setup screen over everything.
  $img = New-Object System.Drawing.Bitmap 1, 1
  if ($win) {
    $r = New-Object Win+Rect
    [Win]::GetWindowRect($win.MainWindowHandle, [ref]$r) | Out-Null
    $img = New-Object System.Drawing.Bitmap ($r.Right - $r.Left), ($r.Bottom - $r.Top)
    $g = [System.Drawing.Graphics]::FromImage($img)
    $dc = $g.GetHdc(); [Win]::PrintWindow($win.MainWindowHandle, $dc, 2) | Out-Null; $g.ReleaseHdc($dc)
  }
  $blue = 0; $red = 0; $all = 0
  for ($y = 2; $y -lt $img.Height; $y += 5) { for ($x = 2; $x -lt $img.Width; $x += 5) {
    $c = $img.GetPixel($x, $y); $all++
    if ($c.B -gt $c.R + 30 -and $c.B -gt 120) { $blue++ }
    if ($c.R -gt 170 -and $c.G -lt 70 -and $c.B -lt 90) { $red++ }      # the red of badges and devices to check
  } }
  Check "interface drawn ($image)" ($all -and $blue / $all -gt 0.15 -and $red -ge $minRed) "$($img.Width) x $($img.Height), $blue blue dots of $all, $red red"
  $img.Save("$pwd\dist\$image.png")
  Check "app running ($image)" ($null -ne (Get-Process voisin-malin -ErrorAction SilentlyContinue))
  if ($win) { $win.CloseMainWindow() | Out-Null }
  foreach ($i in 1..20) { Start-Sleep 1; if (-not (Get-Process voisin-malin -ErrorAction SilentlyContinue)) { break } }
  Check "app stops with its window ($image)" ($null -eq (Get-Process voisin-malin -ErrorAction SilentlyContinue))
}
Window $null 'ecran-depart' 0
Window '--demo' 'ecran-demo' 25
exit $bad
