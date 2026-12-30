Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Text; using System.Drawing; using System.Runtime.InteropServices;
public static class U {
 [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(Point p);
 [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr h, uint f);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
 public struct R { public int L,T,Ri,B; }
}
'@ -ReferencedAssemblies System.Drawing.Common, System.Drawing.Primitives, System.Drawing, System.Runtime, System.Runtime.InteropServices
function Who($h) { $p=0; [void][U]::GetWindowThreadProcessId($h,[ref]$p); $c=New-Object Text.StringBuilder 200; [void][U]::GetClassName($h,$c,200); $t=New-Object Text.StringBuilder 200; [void][U]::GetWindowText($h,$t,200); "$((Get-Process -Id $p).ProcessName) [$c] '$t'" }
function Grid($img) { for ($y=5;$y -lt $img.Height;$y+=40){$l='';for($x=5;$x -lt $img.Width;$x+=40){$c=$img.GetPixel($x,$y);$d=if($c.GetBrightness() -gt 0.5){'.'}else{':'};if($c.B -gt $c.R+30 -and $c.B -gt 120){$d='b'};if($c.R -gt $c.B+40 -and $c.R -gt 150){$d='R'};$l+=$d};$l} }
function Shot { $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $i=New-Object System.Drawing.Bitmap $b.Width,$b.Height; [System.Drawing.Graphics]::FromImage($i).CopyFromScreen(0,0,0,0,$i.Size); $i }
Start-Process (Resolve-Path dist\voisin-malin.exe).Path -ArgumentList '--demo'
foreach($i in 1..60){Start-Sleep 1;$w=Get-Process msedge -ea 0|?{$_.MainWindowTitle -like 'Voisin Malin*'}|select -First 1;if($w){break}}
Start-Sleep 5
"edge handle $($w.MainWindowHandle)"
"foreground: $(Who ([U]::GetForegroundWindow()))"
foreach($p in @(100,100),@(500,400),@(900,700)){ $h=[U]::GetAncestor([U]::WindowFromPoint([Drawing.Point]::new($p[0],$p[1])),2); "at $p : $(Who $h)" }
"-- screen"; Grid (Shot)
$h=[U]::GetAncestor([U]::WindowFromPoint([Drawing.Point]::new(500,400)),2)
try { $e=[Windows.Automation.AutomationElement]::FromHandle($h); $e.FindAll('Descendants',[Windows.Automation.Condition]::TrueCondition)|select -First 40|%{"  ui: $($_.Current.ControlType.ProgrammaticName) $($_.Current.Name)"} } catch { "ui $_" }
$r=New-Object U+R; [void][U]::GetWindowRect($w.MainWindowHandle,[ref]$r); "edge rect $($r.L) $($r.T) $($r.Ri) $($r.B)"
$i=New-Object Drawing.Bitmap ($r.Ri-$r.L),($r.B-$r.T); $g=[Drawing.Graphics]::FromImage($i); $dc=$g.GetHdc(); $ok=[U]::PrintWindow($w.MainWindowHandle,$dc,2); $g.ReleaseHdc($dc); "-- edge window itself, PrintWindow $ok"; Grid $i
"-- processes"; (Get-Process|?{$_.SessionId -eq (Get-Process -Id $PID).SessionId}|select -Expand ProcessName -Unique) -join ', '
exit 0
