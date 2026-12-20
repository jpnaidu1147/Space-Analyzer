param(
    [Parameter(Mandatory)][ValidateSet('Explorer','RemoveExplorer','Schedule','Email')][string]$Action,
    [string]$Path = 'C:\',
    [string]$Report = "$env:USERPROFILE\Space-Analyzer.xlsx",
    [string]$Recipient,
    [long]$AlertBytes = 0
)
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'Space-Analyzer.exe'
if (!(Test-Path -LiteralPath $exe)) { throw 'Place beside Space-Analyzer.exe' }
if ($Action -eq 'Email') {
    if (!$Recipient) { throw 'Specify -Recipient' }
    $mail = (New-Object -ComObject Outlook.Application).CreateItem(0)
    $mail.To = $Recipient
    $mail.Subject = 'Space-Analyzer storage report'
    $mail.Attachments.Add((Resolve-Path -LiteralPath $Report).Path) | Out-Null
    $mail.Display()
} elseif ($Action -eq 'Schedule') {
    if ($Path.Contains('"') -or $Report.Contains('"')) { throw 'Invalid path' }
    $quotedPath = $Path.TrimEnd('\') + '\.'
    $argsText = '-alert {0} -out "{1}" -- "{2}"' -f $AlertBytes, $Report, $quotedPath
    $job = New-ScheduledTaskAction -Execute $exe -Argument $argsText
    $daily = New-ScheduledTaskTrigger -Daily -At 9am
    Register-ScheduledTask -TaskName 'Space-Analyzer daily' -Action $job -Trigger $daily
} else {
    foreach ($kind in 'Directory','Drive') {
        $key = "HKCU:\Software\Classes\$kind\shell\SpaceAnalyzer"
        if ($Action -eq 'Explorer') {
            New-Item "$key\command" -Force | Out-Null
            Set-Item $key -Value 'Analyze storage'
            Set-Item "$key\command" -Value ('"{0}" -gui -- "%1\."' -f $exe)
        } elseif (Test-Path $key) {
            Remove-Item "$key\command"
            Remove-Item $key
        }
    }
}
