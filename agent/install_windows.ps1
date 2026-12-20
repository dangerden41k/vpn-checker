# Установка агента проверки из России (Windows).
# Запуск из папки репозитория:  powershell -ExecutionPolicy Bypass -File agent\install_windows.ps1
$ErrorActionPreference = "Stop"
$agent = Join-Path $PSScriptRoot "ru_agent.py"
$py = (Get-Command python -ErrorAction SilentlyContinue)
if (-not $py) { Write-Host "Нужен Python 3.9+ (python.org, галочка Add to PATH). Поставьте и запустите снова."; exit 1 }
$tokenFile = Join-Path $PSScriptRoot "token.txt"
if (-not (Test-Path $tokenFile)) {
    $t = Read-Host "Вставьте токен (fine-grained, Contents: Read and write ТОЛЬКО на vpn-checker-private)"
    Set-Content -Path $tokenFile -Value $t.Trim() -NoNewline
    icacls $tokenFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
}
Write-Host "Пробный запуск (VPN/Happ должен быть выключен)..."
& $py.Source $agent --dry-run --limit 10
Write-Host "Создаю задачу: раз в 4 часа, пока вы в системе."
schtasks /Create /TN "vpn-ru-agent" /SC HOURLY /MO 4 /TR "`"$($py.Source)`" `"$agent`"" /F | Out-Null
Write-Host "Готово. Лог: $PSScriptRoot\agent.log. Удалить задачу: schtasks /Delete /TN vpn-ru-agent /F"
