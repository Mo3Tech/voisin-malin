Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class U {
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
 public struct R { public int L,T,Ri,B; }
}
'@
function Dump($n,$i){ $s=New-Object Drawing.Bitmap $i,([int]($i.Width*0.7)),([int]($i.Height*0.7)); $m=New-Object IO.MemoryStream; $s.Save($m,[Drawing.Imaging.ImageFormat]::Jpeg); $t=[Convert]::ToBase64String($m.ToArray()); for($k=0;$k -lt $t.Length;$k+=4000){"IMG $n "+$t.Substring($k,[Math]::Min(4000,$t.Length-$k))} }
$exe=(Resolve-Path dist\voisin-malin.exe).Path
foreach($run in 'start','demo','demo2'){
(New-Object -ComObject Shell.Application).MinimizeAll(); Start-Sleep 1
if($run -eq 'start'){Start-Process $exe}else{Start-Process $exe -ArgumentList '--demo'}
foreach($i in 1..60){Start-Sleep 1;$w=Get-Process msedge -ea 0|?{$_.MainWindowTitle -like 'Voisin Malin*'}|select -First 1;if($w){break}}
Start-Sleep 5
$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $i=New-Object Drawing.Bitmap $b.Width,$b.Height; [Drawing.Graphics]::FromImage($i).CopyFromScreen(0,0,0,0,$i.Size); Dump "$run-screen" $i
$r=New-Object U+R; [void][U]::GetWindowRect($w.MainWindowHandle,[ref]$r); "RECT $run $($r.L) $($r.T) $($r.Ri) $($r.B)"
$i=New-Object Drawing.Bitmap ($r.Ri-$r.L),($r.B-$r.T); $g=[Drawing.Graphics]::FromImage($i); $dc=$g.GetHdc(); [void][U]::PrintWindow($w.MainWindowHandle,$dc,2); $g.ReleaseHdc($dc); Dump "$run-window" $i
[void]$w.CloseMainWindow(); foreach($k in 1..20){Start-Sleep 1; if(-not(Get-Process voisin-malin -ea 0)){break}}
}
exit 0
