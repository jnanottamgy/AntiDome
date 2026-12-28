param([string]$First='ps',[int]$Cap=70)
$ErrorActionPreference='SilentlyContinue'
$extList='.exe','.dll','.sys','.scr','.com','.pif','.cpl','.ps1','.vbs','.js','.hta','.bat','.cmd','.lnk','.msi','.jar'
$work={
  param($stack,$found,$deadline,$exts)
  $files=0;$dirs=0;$miss=0
  $set=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); foreach($e in $exts){[void]$set.Add($e)}
  $d=$null
  while([DateTime]::UtcNow -lt $deadline){
    if(-not $stack.TryPop([ref]$d)){ if(++$miss -gt 40){break}; [Threading.Thread]::Sleep(8); continue }
    $miss=0;$dirs++
    try{ foreach($f in ([IO.DirectoryInfo]$d).EnumerateFileSystemInfos()){
      $a=[int]$f.Attributes
      if($a -band 16){ if(-not($a -band 1024)){ $stack.Push($f.FullName) }; continue }
      $files++
      if($set.Contains($f.Extension)){ $found.Enqueue($f.FullName) } } }catch{}
  }
  "$files,$dirs"
}
function PsRace([int]$n,[string]$root='C:\'){
  $stack=New-Object 'System.Collections.Concurrent.ConcurrentStack[string]'; $stack.Push($root); $found=New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
  $pool=[RunspaceFactory]::CreateRunspacePool(1,$n); $pool.Open(); $sw=[Diagnostics.Stopwatch]::StartNew(); $dl=[DateTime]::UtcNow.AddSeconds($Cap)
  $jobs=1..$n|%{ $p=[PowerShell]::Create(); $p.RunspacePool=$pool; [void]$p.AddScript($work).AddArgument($stack).AddArgument($found).AddArgument($dl).AddArgument($extList); @{p=$p;h=$p.BeginInvoke()} }
  $f=0;$d=0; foreach($j in $jobs){ $r=$j.p.EndInvoke($j.h); $x=("$r" -split ','); $f+=[int]$x[0]; $d+=[int]$x[1]; $j.p.Dispose() }; $pool.Close()
  "PS x$n files=$f dirs=$d programs=$($found.Count) left=$($stack.Count) secs=$([math]::Round($sw.Elapsed.TotalSeconds,1)) rate=$([int]($f/$sw.Elapsed.TotalSeconds))/s"
}
$cs=@'
using System; using System.IO; using System.Collections.Concurrent; using System.Collections.Generic; using System.Threading; using System.Threading.Tasks;
public static class AdRace { public static string Go(string root,int n,int cap,string[] exts){ var set=new HashSet<string>(exts,StringComparer.OrdinalIgnoreCase); var st=new ConcurrentStack<string>(); st.Push(root); long files=0,dirs=0,prog=0; int busy=0; var end=DateTime.UtcNow.AddSeconds(cap); var sw=System.Diagnostics.Stopwatch.StartNew();
 var ts=new Thread[n]; for(int i=0;i<n;i++){ ts[i]=new Thread(()=>{ string d; while(DateTime.UtcNow<end){ if(!st.TryPop(out d)){ if(Volatile.Read(ref busy)==0&&st.IsEmpty) break; Thread.Sleep(2); continue; } Interlocked.Increment(ref busy); try{ foreach(var f in new DirectoryInfo(d).EnumerateFileSystemInfos()){ int a=(int)f.Attributes; if((a&16)!=0){ if((a&1024)==0) st.Push(f.FullName); continue; } Interlocked.Increment(ref files); if(set.Contains(f.Extension)) Interlocked.Increment(ref prog); } }catch{} Interlocked.Increment(ref dirs); Interlocked.Decrement(ref busy); } }); ts[i].Start(); } foreach(var t in ts)t.Join();
 return "C# x"+n+" files="+files+" dirs="+dirs+" programs="+prog+" left="+st.Count+" secs="+Math.Round(sw.Elapsed.TotalSeconds,1)+" rate="+(int)(files/sw.Elapsed.TotalSeconds)+"/s"; } }
'@
"cores=$env:NUMBER_OF_PROCESSORS ps=$($PSVersionTable.PSVersion)"
$sw=[Diagnostics.Stopwatch]::StartNew(); Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Continue; "Add-Type compile ms=$([int]$sw.Elapsed.TotalMilliseconds)"
"--- cold disk, first in line: $First"
if($First -eq 'cs'){ [AdRace]::Go('C:\',8,$Cap,$extList) } else { PsRace 8 }
"--- warm"
PsRace 1 'C:\Program Files'; PsRace 4 'C:\Program Files'; PsRace 8 'C:\Program Files'; PsRace 16 'C:\Program Files'
[AdRace]::Go('C:\Program Files',1,$Cap,$extList); [AdRace]::Go('C:\Program Files',8,$Cap,$extList)
PsRace 8; [AdRace]::Go('C:\',8,$Cap,$extList)
"--- signatures, 160 files"
$fs=@(Get-ChildItem 'C:\Program Files' -Filter *.dll -Recurse -Depth 4 | select -First 480 | % FullName)
$a=$fs[0..159];$b=$fs[160..319]
$sw.Restart(); $null=$a|%{Get-AuthenticodeSignature -LiteralPath $_}; "one at a time: $([int]($sw.Elapsed.TotalMilliseconds/160)) ms/file"
$pool=[RunspaceFactory]::CreateRunspacePool(1,8);$pool.Open(); $sw.Restart(); $js=0..7|%{ $i=$_; $p=[PowerShell]::Create();$p.RunspacePool=$pool; [void]$p.AddScript({param($l) foreach($x in $l){Get-AuthenticodeSignature -LiteralPath $x}}).AddArgument(@($b[($i*20)..($i*20+19)])); @{p=$p;h=$p.BeginInvoke()} }; $c=0; foreach($j in $js){$c+=$j.p.EndInvoke($j.h).Count}; "eight at once: $([int]($sw.Elapsed.TotalMilliseconds/160)) ms/file n=$c"
"--- owner check on System32"
$fs=@(Get-ChildItem C:\Windows\System32 -Filter *.exe | select -First 300 | % FullName); $sw.Restart(); $o=$fs|%{ (Get-Acl -LiteralPath $_).Owner }; "Get-Acl ms/file=$([math]::Round($sw.Elapsed.TotalMilliseconds/300,2)) $(($o|group|%{"$($_.Name):$($_.Count)"}) -join ' ')"
"--- hash drivers, eight at once"
$dr=@(Get-ChildItem C:\Windows\System32\drivers -Filter *.sys | % FullName); $sw.Restart(); $js=0..7|%{ $i=$_; $p=[PowerShell]::Create();$p.RunspacePool=$pool; [void]$p.AddScript({param($l) $s=[Security.Cryptography.SHA256]::Create(); $n=0; foreach($x in $l){ try{$h=[IO.File]::OpenRead($x); $null=$s.ComputeHash($h); $h.Close(); $n++}catch{} }; $n}).AddArgument(@(for($k=$i;$k -lt $dr.Count;$k+=8){$dr[$k]})); @{p=$p;h=$p.BeginInvoke()} }; $c=0; foreach($j in $js){$c+=[int]("$($j.p.EndInvoke($j.h))")}; "n=$c secs=$([math]::Round($sw.Elapsed.TotalSeconds,1))"
