# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
#
# Installe la commande warden pour le compte courant, sous Windows, dans
# %USERPROFILE%\.local\bin. Le binaire vient de la version publiée, son
# empreinte SHA-256 est vérifiée avant usage.

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$depot = 'https://github.com/terrypsv/Warden'
$dossier = Join-Path $env:USERPROFILE '.local\bin'
$couleurs = -not $env:NO_COLOR

function Ecrire([string]$Texte = '', [string]$Couleur = '', [switch]$SansRetour) {
    $p = @{ Object = $Texte; NoNewline = [bool]$SansRetour }
    if ($couleurs -and $Couleur) { $p.ForegroundColor = $Couleur }
    Write-Host @p
}

function Echouer([string]$Raison, [string[]]$Details = @()) {
    $e = New-Object System.InvalidOperationException $Raison
    $e.Data['details'] = $Details
    throw $e
}

function Aide {
    Ecrire @"
Installe la commande warden pour votre compte, dans %USERPROFILE%\.local\bin.

  .\installer.ps1                  dernière version publiée
  .\installer.ps1 -Version 1.6.0   cette version, à partir de la 1.3.0
  .\installer.ps1 -Dev             commande liée à ce clone, demande Go
  .\installer.ps1 -Help            affiche cette aide

L'empreinte SHA-256 du binaire est vérifiée avant usage. Sans droits
d'administration.
"@
}

# Lance un programme et rend son code et sa sortie, erreurs comprises.
function Invoquer([string]$Programme, [string[]]$Arguments) {
    $avant = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lignes = @(& $Programme @Arguments 2>&1 | ForEach-Object { "$_" })
        [pscustomobject]@{ Code = $LASTEXITCODE; Texte = ($lignes -join "`n").Trim() }
    }
    finally { $ErrorActionPreference = $avant }
}

function Telecharger([string]$Adresse, [string]$Fichier) {
    try { Invoke-WebRequest -UseBasicParsing -Uri $Adresse -OutFile $Fichier -TimeoutSec 120 }
    catch { Echouer 'Téléchargement impossible.' @($Adresse, $_.Exception.Message, 'Vérifier la connexion, et que cette version existe.') }
}

function PreparerPubliee([string]$Travail, [string]$Version) {
    $machine = $env:PROCESSOR_ARCHITEW6432
    if (-not $machine) { $machine = $env:PROCESSOR_ARCHITECTURE }
    $architecture = switch ($machine) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        default { Echouer "Architecture non prise en charge, $machine." @('Warden est publié pour x86-64 et ARM 64 bits.') }
    }
    $adresse = "$depot/releases/latest/download/SHA256SUMS"
    if ($Version) { $adresse = "$depot/releases/download/v$Version/SHA256SUMS" }
    $sommes = Join-Path $Travail 'SHA256SUMS'
    Telecharger $adresse $sommes

    # Le nom du binaire porte la version, la liste d'empreintes la donne donc.
    $trouve = [regex]::Matches([IO.File]::ReadAllText($sommes), "(?m)^([0-9a-f]{64}) [ *](warden_(\d+\.\d+\.\d+)_windows_$architecture\.exe)\r?$")
    if ($trouve.Count -ne 1) { Echouer "La liste d'empreintes ne contient pas ce qui est attendu." @($adresse) }
    $attendue = $trouve[0].Groups[1].Value
    $nom = $trouve[0].Groups[2].Value
    if (-not $Version) { $Version = $trouve[0].Groups[3].Value }

    Ecrire "Téléchargement de Warden $Version" 'DarkGray'
    $fichier = Join-Path $Travail 'warden.exe'
    Telecharger "$depot/releases/download/v$Version/$nom" $fichier
    $obtenue = (Get-FileHash -LiteralPath $fichier -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($obtenue -ne $attendue) {
        Echouer "L'empreinte du binaire ne correspond pas, il n'est pas installé." @("Attendue $attendue", "Obtenue  $obtenue")
    }
    @{
        Fichier   = $fichier
        Attendu   = "Warden $Version par Terry PASSAVE"
        Precision = "Version publiée, empreinte vérifiée, windows $architecture"
        MiseAJour = 'relancer .\installer.ps1'
    }
}

function PreparerDev([string]$Travail) {
    $module = Join-Path $PSScriptRoot 'go.mod'
    if (-not (Test-Path -LiteralPath $module) -or -not (Select-String -LiteralPath $module -Pattern '^module github\.com/terrypsv/Warden$' -Quiet)) {
        Echouer '-Dev se lance depuis un clone de Warden.' @("Dossier lu, $PSScriptRoot")
    }
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        Echouer 'Go est introuvable, -Dev en a besoin.' @("L'installer depuis https://go.dev/dl/, puis rouvrir PowerShell et relancer ce script.")
    }
    $cache = Join-Path $env:USERPROFILE '.cache\warden'
    New-Item -ItemType Directory -Force -Path $cache | Out-Null
    $binaire = Join-Path $cache 'warden-dev.exe'

    # cmd lit ses fichiers dans la page de codes OEM. Un chemin qu'elle ne sait
    # pas écrire donnerait une commande cassée, mieux vaut le dire.
    $oem = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    # La commande recompile à chaque appel, Go ne refait que ce qui a changé.
    $texte = @(
        '@echo off'
        'rem Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.'
        ('go build -C "{0}" -o "{1}" ./cmd/warden || exit /b 2' -f $PSScriptRoot.Replace('%', '%%'), $binaire.Replace('%', '%%'))
        ('"{0}" %*' -f $binaire.Replace('%', '%%'))
        ''
    ) -join "`r`n"
    if ($oem.GetString($oem.GetBytes($texte)) -ne $texte) {
        Echouer 'Le chemin de ce clone contient un caractère que cmd ne sait pas lire.' @($PSScriptRoot)
    }
    $fichier = Join-Path $Travail 'warden.cmd'
    [IO.File]::WriteAllText($fichier, $texte, $oem)
    @{
        Fichier   = $fichier
        Attendu   = 'Warden dev par Terry PASSAVE'
        Precision = "Mode développement, lié à ce clone, $((Invoquer 'go' @('env', 'GOVERSION')).Texte)"
        MiseAJour = 'git pull suffit, la commande suit ce clone'
    }
}

# Ajoute le dossier au PATH du compte sans développer les variables déjà écrites.
function CompleterPath {
    $cle = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $actuel = [string]$cle.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $entrees = @($actuel -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).Trim(' "').TrimEnd('\') })
        if ($entrees -contains $dossier) { return }
        $nouveau = (@($actuel.TrimEnd(';'), $dossier) | Where-Object { $_ }) -join ';'
        $cle.SetValue('Path', $nouveau, 'ExpandString')
    }
    finally { $cle.Close() }
    # Écrire puis retirer une variable prévient les programmes ouverts.
    [Environment]::SetEnvironmentVariable('WARDEN_INSTALLATION', '1', 'User')
    [Environment]::SetEnvironmentVariable('WARDEN_INSTALLATION', $null, 'User')
}

function Installer([string[]]$Options) {
    $dev = $false
    $version = ''
    for ($i = 0; $i -lt $Options.Count; $i++) {
        switch -Regex ($Options[$i]) {
            '^--?dev$' { $dev = $true; break }
            '^(--?help|-h)$' { Aide; return }
            '^--?version$' {
                $i++
                if ($i -ge $Options.Count) { Echouer '-Version attend un numéro, par exemple 1.6.0.' }
                $version = $Options[$i] -replace '^v', ''
                break
            }
            default { Echouer "Option inconnue, $($Options[$i])." @('Options possibles, -Version, -Dev et -Help.') }
        }
    }
    if ($version -and $version -notmatch '^\d+\.\d+\.\d+$') { Echouer "Numéro de version invalide, $version." @('Forme attendue, 1.6.0.') }
    if ($version -and $dev) { Echouer "-Version et -Dev s'excluent." }

    $compte = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($compte.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Echouer "Relancer ce script dans un terminal ordinaire, sans droits d'administration." @("Warden s'installe pour votre compte.")
    }

    $travail = Join-Path ([IO.Path]::GetTempPath()) ('warden-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $travail | Out-Null
    try {
        if ($dev) { $c = PreparerDev $travail } else { $c = PreparerPubliee $travail $version }
        $r = Invoquer $c.Fichier @('--version')
        if ($r.Code -ne 0 -or $r.Texte -ne $c.Attendu) {
            Echouer "La commande ne répond pas comme prévu, elle n'est pas installée." @("Attendu $($c.Attendu)", "Obtenu  $($r.Texte)")
        }
        New-Item -ItemType Directory -Force -Path $dossier | Out-Null
        $commande = Join-Path $dossier (Split-Path -Leaf $c.Fichier)
        try {
            Copy-Item -LiteralPath $c.Fichier -Destination $commande -Force
            # warden.exe passe avant warden.cmd, un seul des deux doit rester.
            foreach ($nom in 'warden.exe', 'warden.cmd') {
                $autre = Join-Path $dossier $nom
                if ($autre -ne $commande -and (Test-Path -LiteralPath $autre)) { Remove-Item -LiteralPath $autre -Force }
            }
        }
        catch { Echouer 'La commande installée ne peut pas être remplacée.' @($_.Exception.Message, 'Fermer Warden, puis relancer ce script.') }
    }
    finally { Remove-Item -LiteralPath $travail -Recurse -Force -ErrorAction SilentlyContinue }

    $rouvrir = @($env:Path -split ';' | ForEach-Object { $_.Trim(' "').TrimEnd('\') }) -notcontains $dossier
    if ($rouvrir) { CompleterPath }

    $largeur = [Math]::Max($r.Texte.Length, $c.Precision.Length) + 2
    Ecrire
    Ecrire ('  ┌' + (' ' * $largeur) + '┐') 'DarkCyan'
    Ecrire "    $($r.Texte)"
    Ecrire "    $($c.Precision)" 'DarkGray'
    Ecrire ('  └' + (' ' * $largeur) + '┘') 'DarkCyan'
    Ecrire
    foreach ($l in @('warden validate', 'contrôle la matrice de zones'), @('warden verify', 'mesure et compare à la matrice'),
        @('warden discover', 'cherche les services non déclarés'), @('warden help', 'toutes les commandes')) {
        Ecrire ('    ' + $l[0].PadRight(18)) 'DarkCyan' -SansRetour
        Ecrire (' ' + $l[1])
    }
    Ecrire
    Ecrire "    Mise à jour   $($c.MiseAJour)"
    Ecrire "    Retrait       Remove-Item `"$commande`""

    if ($rouvrir) {
        Ecrire
        Ecrire '  Fermer et rouvrir le terminal pour que la commande warden soit reconnue.' 'DarkYellow'
    }
    else {
        $vue = Get-Command warden -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($vue -and $vue.Source -ne $commande) {
            Ecrire
            Ecrire "  Une autre commande passe avant celle-ci dans le PATH, $($vue.Source) ($((Invoquer $vue.Source @('version')).Texte))." 'DarkYellow'
            Ecrire '  La retirer, ou placer .local\bin plus tôt dans le PATH.'
        }
    }
    Ecrire
}

$code = 0
$encodage = $null
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try {
        $encodage = [Console]::OutputEncoding
        [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
    }
    catch { $encodage = $null }
    Installer @($args)
}
catch {
    $code = 1
    Ecrire
    Ecrire "Installation arrêtée. $($_.Exception.Message)" 'Red'
    foreach ($detail in @($_.Exception.Data['details'])) { if ($detail) { Ecrire "  $detail" } }
}
finally { if ($encodage) { [Console]::OutputEncoding = $encodage } }
exit $code
