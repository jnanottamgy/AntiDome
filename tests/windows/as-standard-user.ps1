# Runs run.ps1 as an ordinary user without admin rights, then removes that user. Passes -Quick on.
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot); $copy = 'C:\adtest'
Copy-Item -LiteralPath $root -Destination $copy -Recurse -Force
& icacls $copy /grant '*S-1-5-32-545:(OI)(CI)M' /q | Out-Null
$word = ConvertTo-SecureString "Ad!$([guid]::NewGuid().ToString('N').Substring(0, 14))" -AsPlainText -Force
New-LocalUser adordinary -Password $word | Out-Null; Add-LocalGroupMember -SID S-1-5-32-545 -Member adordinary -ErrorAction SilentlyContinue
$who = New-Object Management.Automation.PSCredential "$env:COMPUTERNAME\adordinary", $word
Set-Content "$copy\go.cmd" "@cd /d $copy & powershell -NoProfile -ExecutionPolicy Bypass -File $copy\tests\windows\run.ps1 -Standard $args > $copy\out.txt 2>&1"
$p = Start-Process "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/d', '/c', "$copy\go.cmd" -Credential $who -LoadUserProfile -WorkingDirectory $copy -PassThru
if (-not $p.WaitForExit(1500000)) { $p.Kill(); 'TIMED OUT' }
Get-Content "$copy\out.txt"
Remove-LocalUser adordinary
$end = if (Select-String -LiteralPath "$copy\out.txt" -Pattern '^== ALL GOOD' -Quiet) { 'ALL GOOD' } else { 'NOT GOOD' }
Set-Content "$env:TEMP\antidome-test.txt" $end
exit [int]($end -ne 'ALL GOOD')
