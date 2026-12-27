# Essai de dist\demon.exe sur un vrai Windows, comme un double-clic. Laisse une image de l'écran.
$ErrorActionPreference = 'Stop'
$bad = 0
function Check($name, $ok) { if ($ok) { "OK    $name" } else { "ECHEC $name"; $script:bad++ } }
$exe = Resolve-Path dist\demon.exe

Check 'version' ((& $exe --version | Out-String) -match '\d+\.\d+\.\d+')

# Capture en ligne de commande, sur notre propre connexion
$job = Start-Job { Start-Sleep 6; 1..5 | ForEach-Object { Invoke-WebRequest http://example.com -UseBasicParsing | Out-Null; Start-Sleep 1 } }
$cap = Start-Process $exe -ArgumentList 'capture', '--count', '5', '--write', 'dist\essai.pcap' -PassThru -WindowStyle Hidden
Check 'capture dans un fichier' ($cap.WaitForExit(60000) -and (Test-Path dist\essai.pcap) -and (Get-Item dist\essai.pcap).Length -gt 100)
$job | Wait-Job | Out-Null
Remove-Item dist\essai.pcap -ErrorAction SilentlyContinue

# Double-clic : une fenêtre s'ouvre ; la fermer arrête l'application
Start-Process $exe
$win = $null
foreach ($i in 1..60) {
  Start-Sleep 1
  $win = Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like 'D?mon*' } | Select-Object -First 1
  if ($win) { break }
}
Check 'fenetre ouverte' ($null -ne $win)
Start-Sleep 6
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$img = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($img).CopyFromScreen(0, 0, 0, 0, $img.Size)
$img.Save("$pwd\dist\ecran.png")
Check 'application en marche' ($null -ne (Get-Process demon -ErrorAction SilentlyContinue))
if ($win) { $win.CloseMainWindow() | Out-Null }
foreach ($i in 1..20) { Start-Sleep 1; if (-not (Get-Process demon -ErrorAction SilentlyContinue)) { break } }
Check 'arret avec la fenetre' ($null -eq (Get-Process demon -ErrorAction SilentlyContinue))
exit $bad
