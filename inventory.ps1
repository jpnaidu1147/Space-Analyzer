# Windows-only metadata adapters. Never open message bodies or download devices' files.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$items = [Collections.Generic.List[object]]::new()
function Add-Entry($path, $folder, $size, $modified) {
    $row = @{ Path = $path; IsDir = [bool]$folder; Size = [long]$size }
    if ($modified) { $row.ModTime = ([datetime]$modified).ToUniversalTime().ToString('o') }
    $items.Add($row)
}
function Read-MailFolder($folder, $prefix) {
    foreach ($message in $folder.Items) {
        $name = ([string]$message.Subject).Replace('/', '_') + ' [' + $message.EntryID + ']'
        Add-Entry ($prefix + $name) $false $message.Size $message.LastModificationTime
    }
    foreach ($child in $folder.Folders) {
        $path = $prefix + $child.Name.Replace('/', '_')
        Add-Entry $path $true 0 $null
        Read-MailFolder $child ($path + '/')
    }
}
function Read-DeviceFolder($folder, $prefix) {
    foreach ($item in $folder.Items()) {
        $path = $prefix + $item.Name.Replace('/', '_')
        if ($item.IsFolder) {
            Add-Entry $path $true 0 $null
            Read-DeviceFolder $item.GetFolder ($path + '/')
        } else {
            $size = $item.ExtendedProperty('System.Size')
            if ($null -eq $size) { throw "No size for $path" }
            Add-Entry $path $false $size $item.ExtendedProperty('System.DateModified')
        }
    }
}
if ($env:SPACE_KIND -eq 'outlook') {
    $session = (New-Object -ComObject Outlook.Application).GetNamespace('MAPI')
    $root = $session.Folders.Item($env:SPACE_SOURCE)
    if (!$root) { throw 'Outlook store not found' }
    Read-MailFolder $root ''
} else {
    $computer = (New-Object -ComObject Shell.Application).NameSpace(17)
    $devices = @($computer.Items() | Where-Object { $_.Name -eq $env:SPACE_SOURCE -and !$_.IsFileSystem })
    if ($devices.Count -ne 1) { throw 'Specify one connected device by display name' }
    Read-DeviceFolder $devices[0].GetFolder ''
}
ConvertTo-Json -InputObject $items.ToArray() -Depth 4 -Compress
