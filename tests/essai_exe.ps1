# Essai de dist\voisin-malin.exe comme une personne l'utilise : double-clic, fenêtre, fermeture. Garde des images.
$ErrorActionPreference = 'Stop'
$bad = 0
function Check($name, $ok, $detail) { if ($ok) { "OK    $name  $detail" } else { "ECHEC $name  $detail"; $script:bad++ } }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
try { Set-DisplayResolution -Width 1920 -Height 1080 -Force | Out-Null } catch { "INFO  écran : $_" }
$exe = (Resolve-Path dist\voisin-malin.exe).Path
$env:PATH = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0'      # sans Python
Get-ChildItem env: | Where-Object Name -like 'python*' | ForEach-Object { Remove-Item "env:$($_.Name)" }

Check 'version' ((& $exe --version | Out-String) -match '\d+\.\d+\.\d+') (& $exe --version)

# Sans droits d'administrateur : un message clair, pas une erreur brute
$out = "$env:PUBLIC\essai.txt"
Copy-Item $exe "$env:PUBLIC\vm.exe"
runas /trustlevel:0x20000 "cmd /c $env:PUBLIC\vm.exe capture --autorise --count 1 > $out 2>&1" | Out-Null
foreach ($i in 1..30) { Start-Sleep 1; if ((Test-Path $out) -and (Get-Item $out).Length -gt 20) { break } }
$text = if (Test-Path $out) { Get-Content $out -Raw } else { '' }
Check 'message clair sans droits' ($text -match "administrateur" -and $text -notmatch 'Traceback') $text
$text = (& $exe scan 2>&1 | Out-String)
Check 'accord demandé en ligne de commande' ($text -match '--autorise') $text.Trim()

function Window($argsList, $image) {
  if ($argsList) { Start-Process $exe -ArgumentList $argsList } else { Start-Process $exe }
  $win = $null
  foreach ($i in 1..60) {
    Start-Sleep 1
    $win = Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like 'Voisin Malin*' } | Select-Object -First 1
    if ($win) { break }
  }
  Check "fenêtre ouverte ($image)" ($null -ne $win)
  Start-Sleep 5
  $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $img = New-Object System.Drawing.Bitmap $b.Width, $b.Height
  [System.Drawing.Graphics]::FromImage($img).CopyFromScreen(0, 0, 0, 0, $img.Size)
  $img.Save("$pwd\dist\$image.png")
  Check "application en marche ($image)" ($null -ne (Get-Process voisin-malin -ErrorAction SilentlyContinue))
  if ($win) { $win.CloseMainWindow() | Out-Null }
  foreach ($i in 1..20) { Start-Sleep 1; if (-not (Get-Process voisin-malin -ErrorAction SilentlyContinue)) { break } }
  Check "arrêt avec la fenêtre ($image)" ($null -eq (Get-Process voisin-malin -ErrorAction SilentlyContinue))
}
Window $null 'ecran-depart'
Window '--demo' 'ecran-demo'
exit $bad
