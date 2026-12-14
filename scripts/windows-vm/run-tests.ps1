# Tests NetScout sur un vrai Windows (exécuté dans la VM par logon.cmd).
# Compatible Windows PowerShell 5.1. Écrit tout dans <clé USB>\results\.
#
# Contenu attendu sur la clé USB :
#   bin\netscout-cli.exe, bin\netscout.exe   compilés en release
#   bin\snapshot.exe                         exemple de capture de la fenêtre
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
    # Les tests ignorés (vraie notification…) sont faits pour cette VM jetable. Les SKIP des
    # contrôles qui lisent les sources, absentes ici, restent visibles (--show-output).
    & $exe.FullName --test-threads=4 --include-ignored --show-output > $out 2>&1
    $code = $LASTEXITCODE
    Pop-Location
    $summary = (Select-String -Path $out -Pattern '^test result:' | Select-Object -Last 1).Line
    Check "cargo $($exe.BaseName)" ($code -eq 0) "code $code, $summary"
}

# --- Binaires --------------------------------------------------------------------------
$version = & $Cli --version 2>&1
Check 'netscout-cli --version' ($LASTEXITCODE -eq 0) "$version"

# --- Diagnostic d'un appareil -------------------------------------------------------------
$csv = "$Work\sondes.csv"
# Textes contrôlés en français, quelle que soit la langue de Windows.
$out = & $Cli monitor 127.0.0.1 --duration 5s --csv $csv --lang fr 2>&1
Check 'monitor : bilan' (($LASTEXITCODE -eq 0) -and (($out -join ' ') -match 'Bilan : \d+ sondes')) "$(($out | Select-Object -Last 3) -join ' / ')"
$lines = @(Get-Content $csv -ErrorAction SilentlyContinue).Count
Check 'monitor : CSV des sondes' ($lines -ge 5) "$lines lignes"

# --- Captures de la fenêtre -----------------------------------------------------------------
# Fenêtre de diagnostic, réglages des appareils instables et menu du clic droit, en
# rendu logiciel (pas d'OpenGL dans la VM).
$Snap = "$Work\bin\snapshot.exe"
$Shots = Join-Path $Results 'shots'
New-Item -ItemType Directory -Force $Shots | Out-Null
$env:SNAPSHOT_SIZE = '1360x1180'
$captures = @(
    @('diagnose-light', 'light', 'diagnose=127.0.0.1', 14),
    @('diagnose-dark', 'dark', 'diagnose=127.0.0.1', 14),
    @('watch-unstable-light', 'light', 'watch-scroll=600', 7),
    @('watch-unstable-dark', 'dark', 'watch-scroll=600', 7),
    # Barre de menus native sous Windows : la première ligne du tableau est à y = 174.
    @('menu-light', 'light', 'rightclick=150,174', 5)
)
foreach ($c in $captures) {
    $file = Join-Path $Shots ($c[0] + '.rgba')
    $p = Start-Process -FilePath $Snap -ArgumentList @($file, '127.0.0.1/32', $c[3], $c[1], $c[2]) -Wait -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Shots ($c[0] + '.txt'))
    Check "capture $($c[0])" (($p.ExitCode -eq 0) -and (Test-Path $file)) "code $($p.ExitCode)"
}
# Focus clavier : la boîte de diagnostic ouverte comme par le menu reçoit les touches.
$file = Join-Path $Shots 'keys-diagnose-light.rgba'
$p = Start-Process -FilePath $Snap -ArgumentList @($file, '127.0.0.1/32', 5, 'light', 'keys=diagnose:127.0.0.9') -Wait -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Shots 'keys-diagnose-light.txt')
Check 'capture keys-diagnose-light' (($p.ExitCode -eq 0) -and (Test-Path $file)) "code $($p.ExitCode)"
Remove-Item Env:SNAPSHOT_SIZE

# Taille de départ : sans SNAPSHOT_SIZE, la fenêtre (1560 × 780) ne dépasse pas 90 % de l'écran.
Add-Type -AssemblyName System.Windows.Forms
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$file = Join-Path $Shots 'startup-size-light.rgba'
$err = Join-Path $Shots 'startup-size-light.txt'
$p = Start-Process -FilePath $Snap -ArgumentList @($file, '127.0.0.1/32', 4, 'light', 'stop') -Wait -PassThru -NoNewWindow -RedirectStandardError $err
$size = Select-String -Path $err -Pattern 'fenêtre (\d+)x(\d+) px' -Encoding UTF8 | Select-Object -First 1
$fits = $size -and ([int]$size.Matches[0].Groups[1].Value -le $screen.Width * 0.9 + 1) -and ([int]$size.Matches[0].Groups[2].Value -le $screen.Height * 0.9 + 1)
Check 'taille de départ dans l''écran' ($fits -and $p.ExitCode -eq 0) "écran $($screen.Width)x$($screen.Height), $($size.Line)"

# Nouveautés après une mise à jour depuis la 0.3.0 : le dialogue s'ouvre, et seen_version
# n'est pas écrit tant qu'il n'a pas été fermé. NetScout trouve le dossier par l'API des
# dossiers connus de Windows, sans lire la variable APPDATA détournée plus haut.
$config = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'netscout\config'
New-Item -ItemType Directory -Force $config | Out-Null
$settings = Join-Path $config 'settings.toml'
$saved = if (Test-Path $settings) { Get-Content -Raw $settings } else { $null }
[IO.File]::WriteAllText($settings, "seen_version = `"0.3.0`"`n")
$env:SNAPSHOT_SIZE = '1100x800'
$file = Join-Path $Shots 'changelog-0.3.0-light.rgba'
$p = Start-Process -FilePath $Snap -ArgumentList @($file, '127.0.0.1/32', 4, 'light', 'stop') -Wait -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Shots 'changelog-0.3.0-light.txt')
Remove-Item Env:SNAPSHOT_SIZE
Check 'capture changelog-0.3.0-light' (($p.ExitCode -eq 0) -and (Test-Path $file)) "code $($p.ExitCode)"
$after = Get-Content -Raw $settings
Check 'nouveautés : seen_version gardé tant que le dialogue est ouvert' ($after -match 'seen_version = "0.3.0"') (($after -split "`n" | Select-String 'seen_version') -join ' ')
if ($null -ne $saved) { [IO.File]::WriteAllText($settings, $saved) } else { Remove-Item $settings }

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
# Ligne entière : « désactivée » contient aussi « activée ».
$out = & $Cli watch --background status --lang fr 2>&1
Check 'état de la tâche de fond' (@($out | Where-Object { "$_" -ceq 'Tâche de fond : activée' }).Count -eq 1) "$($out -join ' / ')"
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
