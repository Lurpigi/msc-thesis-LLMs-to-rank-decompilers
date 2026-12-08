# Verifica dei prerequisiti su Windows (PowerShell).
# Uso: powershell -ExecutionPolicy Bypass -File tools\check_env.ps1
$ok = $true
function Check($name, $cond, $detail) {
    if ($cond) { Write-Host "[OK]   $name  $detail" -ForegroundColor Green }
    else { Write-Host "[FAIL] $name  $detail" -ForegroundColor Red; $script:ok = $false }
}

Write-Host "== Hardware =="
$gpu = $null
try { $gpu = & nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>$null } catch {}
if ($gpu) {
    $vram = [int](($gpu -split ',')[1] -replace '[^0-9]', '')
    Check "GPU NVIDIA" ($vram -ge 12000) "$gpu (servono ~12 GB per i modelli 14B in 4 bit)"
} else { Check "GPU NVIDIA" $false "nvidia-smi non trovato" }
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
Check "RAM" ($ram -ge 30) "$ram GB (consigliati 32; Windows ne mostra un po' meno)"
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null } | ForEach-Object {
    $free = [math]::Round($_.Free / 1GB)
    Write-Host "       Disco $($_.Name): $free GB liberi"
}

Write-Host "`n== Software =="
Check "WSL" ((wsl --status 2>$null) -ne $null) "(consigliato: Ubuntu su WSL2)"
$hasDocker = (Get-Command docker -ErrorAction SilentlyContinue) -ne $null
if ($hasDocker) {
    $dv = (docker version --format '{{.Server.Version}}' 2>$null)
    Check "Docker" ($dv) "server $dv (se vuoto: avvia Docker Desktop)"
    $dc = (docker compose version --short 2>$null)
    Check "Docker Compose" ($dc) "$dc"
} else {
    Check "Docker" $false "non installato: installa Docker Desktop con backend WSL2"
}
Check "git" ((Get-Command git -ErrorAction SilentlyContinue) -ne $null) ""
Check "just (opzionale su Windows, necessario in WSL)" ((Get-Command just -ErrorAction SilentlyContinue) -ne $null) ""

Write-Host "`n== GPU dentro Docker (scarica un'immagine CUDA piccola) =="
if ($hasDocker) {
    $out = docker run --rm --gpus all nvidia/cuda:12.1.1-base-ubuntu22.04 nvidia-smi -L 2>&1
    Check "GPU visibile nei container" ($LASTEXITCODE -eq 0) (($out | Where-Object { "$_" -match "^GPU" } | Select-Object -First 1))
} else {
    Check "GPU visibile nei container" $false "saltato: Docker non installato"
}

Write-Host "`n== Repository =="
Check ".env presente" (Test-Path .env) "(copia .env.example in .env e compila i token)"
Check "Dataset costruito" (Test-Path Dataset_maker\Dataset\binary) "(se manca: just dataset)"

if ($ok) { Write-Host "`nTutto pronto." -ForegroundColor Green } else { Write-Host "`nCi sono controlli falliti." -ForegroundColor Yellow }
