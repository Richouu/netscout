# Tests NetScout sur un vrai Windows (exécuté dans la VM par logon.cmd).
# Compatible Windows PowerShell 5.1. Écrit tout dans <clé USB>\results\.
#
# Contenu attendu sur la clé USB :
#   bin\netscout-cli.exe, bin\netscout.exe   compilés en release
#   bin\tests\*.exe                           binaires de test cargo
param([Parameter(Mandatory = $true)][string]$Usb)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$Results = Join-Path $Usb 'results'
New-Item -ItemType Directory -Force $Results | Out-Null
$LogFile = Join-Path $Results 'results.txt'
$Work = 'C:\netscout-work'
$script:Failures = 0

function Log([string]$Message) {
    Add-Content -Path $LogFile -Value $Message -Encoding UTF8
    Write-Output $Message
}

function Check([string]$Label, [bool]$Ok, [string]$Detail) {
    $status = if ($Ok) { 'OK   ' } else { 'ÉCHEC' }
    if (-not $Ok) { $script:Failures++ }
    Log "$status  $Label — $Detail"
}

if (Test-Path $Work) { cmd /c rd /s /q "$Work" }
New-Item -ItemType Directory -Force "$Work" | Out-Null
Copy-Item -Recurse (Join-Path $Usb 'bin') "$Work\bin"
$Cli = "$Work\bin\netscout-cli.exe"
# Données jetables : ni réglages ni historique de la session de test ne sont touchés.
$env:APPDATA = "$Work\appdata"
$env:LOCALAPPDATA = "$Work\localappdata"
New-Item -ItemType Directory -Force $env:APPDATA, $env:LOCALAPPDATA | Out-Null

$os = Get-CimInstance Win32_OperatingSystem
Log "=== NetScout — tests Windows ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ==="
Log "Système : $($os.Caption) $($os.Version)"
Log ''

# --- Tests cargo ----------------------------------------------------------------------
foreach ($exe in Get-ChildItem "$Work\bin\tests\*.exe" | Sort-Object Name) {
    $out = Join-Path $Results ("test-" + $exe.BaseName + ".txt")
    Push-Location $Work
    # Les tests ignorés (vraie notification…) sont faits pour cette VM jetable.
    & $exe.FullName --test-threads=4 --include-ignored > $out 2>&1
    $code = $LASTEXITCODE
    Pop-Location
    $summary = (Select-String -Path $out -Pattern '^test result:' | Select-Object -Last 1).Line
    Check "cargo $($exe.BaseName)" ($code -eq 0) "code $code, $summary"
}

# --- Binaires --------------------------------------------------------------------------
$version = & $Cli --version 2>&1
Check 'netscout-cli --version' ($LASTEXITCODE -eq 0) "$version"

# --- Surveillance -----------------------------------------------------------------------
$out = & $Cli watch --test-notification 2>&1
Check 'notification d''essai' ($LASTEXITCODE -eq 0) "$out"

# Tâche de fond : valeur Run de HKCU, netscout.exe lancé sans fenêtre, puis retrait. La VM
# n'a pas de réseau : la surveillance attend une interface, sans s'arrêter.
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
# Garde-fou : si la commande ne rend pas la main (tube hérité par netscout.exe), tout est
# arrêté au bout de 2 minutes et la vérification échoue, au lieu de bloquer la VM.
$guard = Start-Job { Start-Sleep -Seconds 120; Stop-Process -Name netscout, netscout-cli -Force -ErrorAction SilentlyContinue }
$started = Get-Date
$out = & $Cli watch --background on 2>&1
Check 'la commande rend la main' (((Get-Date) - $started).TotalSeconds -lt 60) "$([int]((Get-Date) - $started).TotalSeconds) s"
Stop-Job $guard; Remove-Job $guard
Check 'tâche de fond activée' ($LASTEXITCODE -eq 0) "$out"
$value = (Get-ItemProperty -Path $RunKey -Name 'NetScout surveillance' -ErrorAction SilentlyContinue).'NetScout surveillance'
Check 'valeur Run écrite' ($value -eq ('"' + "$Work\bin\netscout.exe" + '" --watch-background')) "$value"
Start-Sleep -Seconds 5
$proc = Get-Process -Name netscout -ErrorAction SilentlyContinue
Check 'netscout.exe tourne en tâche de fond' ($null -ne $proc) "$(@($proc).Count) processus"
$out = & $Cli watch --background status 2>&1
Check 'état de la tâche de fond' (($out -join ' ') -match 'activée') "$($out -join ' / ')"
$out = & $Cli watch --background off 2>&1
Check 'tâche de fond désactivée' ($LASTEXITCODE -eq 0) "$out"
$value = (Get-ItemProperty -Path $RunKey -Name 'NetScout surveillance' -ErrorAction SilentlyContinue).'NetScout surveillance'
Check 'valeur Run retirée' ($null -eq $value) "$value"
Start-Sleep -Seconds 12
$proc = Get-Process -Name netscout -ErrorAction SilentlyContinue
Check 'netscout.exe arrêté après la désactivation' ($null -eq $proc) "$(@($proc).Count) processus"
if ($proc) { $proc | Stop-Process -Force }

Log ''
Log "Échecs : $script:Failures"
Set-Content (Join-Path $Results 'DONE') $(if ($script:Failures -eq 0) { 'ok' } else { 'echec' })
