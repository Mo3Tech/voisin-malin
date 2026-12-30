# Test of dist\voisin-malin.exe the way a person uses it: double-click, window, closing. Saves screenshots.
$ErrorActionPreference = 'Stop'
$bad = 0
function Check($name, $ok, $detail) { if ($ok) { "OK    $name  $detail" } else { "FAIL  $name  $detail"; $script:bad++ } }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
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
  (New-Object -ComObject Shell.Application).MinimizeAll(); Start-Sleep 1      # another window may cover the screen
  if ($argsList) { Start-Process $exe -ArgumentList $argsList } else { Start-Process $exe }
  $win = $null
  foreach ($i in 1..60) {
    Start-Sleep 1
    $win = Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like 'Voisin Malin*' } | Select-Object -First 1
    if ($win) { break }
  }
  Check "window open ($image)" ($null -ne $win)
  Start-Sleep 5
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $img = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  [System.Drawing.Graphics]::FromImage($img).CopyFromScreen(0, 0, 0, 0, $img.Size)
  $blue = 0; $red = 0; $all = 0; $sketch = @()
  for ($y = 5; $y -lt $b.Height; $y += 10) { $line = ""; for ($x = 5; $x -lt $b.Width; $x += 10) {
    $c = $img.GetPixel($x, $y)
    $all++; $dot = if ($c.GetBrightness() -gt 0.5) { '.' } else { ':' }
    if ($c.B -gt $c.R + 30 -and $c.B -gt 120) { $blue++; $dot = 'b' }
    if ($c.R -gt $c.B + 40 -and $c.R -gt 150) { $red++; $dot = 'R' }
    if ($x % 40 -eq 5) { $line += $dot }
  }; if ($y % 40 -eq 5) { $sketch += $line } }
  Check "interface on screen ($image)" ($blue / $all -gt 200 / 1296 -and $red / $all -ge $minRed / 1296) "$($b.Width) x $($b.Height), $blue blue dots, $red red"
  if ($blue / $all -le 200 / 1296 -or $red / $all -lt $minRed / 1296) {
    $sketch | ForEach-Object { "INFO  screen: $_" }
    Get-Process | Where-Object MainWindowTitle | ForEach-Object { "INFO  window: $($_.ProcessName), $($_.MainWindowTitle)" }
  }
  $img.Save("$pwd\dist\$image.png")
  Check "app running ($image)" ($null -ne (Get-Process voisin-malin -ErrorAction SilentlyContinue))
  if ($win) { $win.CloseMainWindow() | Out-Null }
  foreach ($i in 1..20) { Start-Sleep 1; if (-not (Get-Process voisin-malin -ErrorAction SilentlyContinue)) { break } }
  Check "app stops with its window ($image)" ($null -eq (Get-Process voisin-malin -ErrorAction SilentlyContinue))
}
Window $null 'ecran-depart' 0
Window '--demo' 'ecran-demo' 6
exit $bad
