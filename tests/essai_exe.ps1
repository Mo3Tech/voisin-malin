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
runas /trustlevel:0x20000 "cmd /c $env:PUBLIC\vm.exe capture --authorized --count 1 > $out 2>&1" | Out-Null
foreach ($i in 1..30) { Start-Sleep 1; if ((Test-Path $out) -and (Get-Item $out).Length -gt 20) { break } }
$text = if (Test-Path $out) { Get-Content $out -Raw } else { '' }
Check 'message clair sans droits' ($text -match "administrator" -and $text -notmatch 'Traceback') $text
$text = (& $exe scan 2>&1 | Out-String)
Check 'accord demandé en ligne de commande' ($text -match '--authorized') $text.Trim()

# Au départ, la question du droit d'analyse assombrit le fond et rien n'est à vérifier :
# le rouge se mesure seulement sur la démonstration.
function Window($argsList, $image, $minRed) {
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
  $blue = 0; $red = 0
  for ($x = 5; $x -lt $b.Width; $x += 40) { for ($y = 5; $y -lt $b.Height; $y += 40) {
    $c = $img.GetPixel($x, $y)
    if ($c.B -gt $c.R + 30 -and $c.B -gt 120) { $blue++ }
    if ($c.R -gt $c.B + 40 -and $c.R -gt 150) { $red++ }
  } }
  Check "interface à l'écran ($image)" ($blue -gt 200 -and $red -ge $minRed) "$($b.Width) x $($b.Height), $blue points bleus, $red rouges"
  $img.Save("$pwd\dist\$image.png")
  Check "application en marche ($image)" ($null -ne (Get-Process voisin-malin -ErrorAction SilentlyContinue))
  if ($win) { $win.CloseMainWindow() | Out-Null }
  foreach ($i in 1..20) { Start-Sleep 1; if (-not (Get-Process voisin-malin -ErrorAction SilentlyContinue)) { break } }
  Check "arrêt avec la fenêtre ($image)" ($null -eq (Get-Process voisin-malin -ErrorAction SilentlyContinue))
}
Window $null 'ecran-depart' 0
Window '--demo' 'ecran-demo' 6
exit $bad
