$token = [Console]::In.ReadLine()
$port = [Console]::In.ReadLine()
$pattern = "%127.0.0.1:$port%"
$query = "SELECT ProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process WHERE (Name = 'chrome.exe' OR Name = 'msedge.exe') AND CommandLine LIKE '$pattern'"
$rows = @(Get-CimInstance -Query $query -ErrorAction Stop)
$handler = Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice' -Name ProgId -ErrorAction SilentlyContinue
$result = @{
  default_handler = $handler
  matching_process_count = $rows.Count
  token_in_command_line = [bool](@($rows | Where-Object { $_.CommandLine.Contains($token) }).Count)
  process_names = @($rows | ForEach-Object { $_.Name } | Select-Object -Unique)
  process_versions = @($rows | ForEach-Object { (Get-Item $_.ExecutablePath).VersionInfo.ProductVersion } | Select-Object -Unique)
}
$result | ConvertTo-Json -Compress
