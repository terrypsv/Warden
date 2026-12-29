#!/usr/bin/env bash
# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
#
# Installe la commande warden pour le compte courant, sous macOS et Linux, dans
# ~/.local/bin. Le binaire vient de la version publiée, son empreinte SHA-256
# est vérifiée avant usage.

# Les ~ entre guillemets sont des textes affichés, pas des chemins.
# shellcheck disable=SC2088

set -euo pipefail

depot=https://github.com/terrypsv/Warden
dossier=$HOME/.local/bin
commande=$dossier/warden
# man cherche de lui-même à côté des dossiers du PATH.
manuel=$HOME/.local/share/man/man1/warden.1

if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
    CYAN=$'\033[36m' GRAS=$'\033[1m' DOUX=$'\033[2m' JAUNE=$'\033[33m' FIN=$'\033[0m'
else
    CYAN='' GRAS='' DOUX='' JAUNE='' FIN=''
fi

aide() {
    cat <<'AIDE'
Installe la commande warden pour votre compte, dans ~/.local/bin.

  ./installer.sh                   dernière version publiée
  ./installer.sh --version 1.6.0   cette version, à partir de la 1.3.0
  ./installer.sh --dev             commande liée à ce clone, demande Go
  ./installer.sh --help            affiche cette aide

L'empreinte SHA-256 du binaire est vérifiée avant usage. Ni sudo ni droits
d'administration.
AIDE
}

echouer() {
    printf '\nInstallation arrêtée. %s\n' "$1" >&2
    shift
    for detail in "$@"; do
        printf '  %s\n' "$detail" >&2
    done
    exit 1
}

mode=publiee
version=
while [[ $# -gt 0 ]]; do
    case $1 in
        --dev) mode=dev ;;
        --version)
            [[ $# -ge 2 ]] || echouer "--version attend un numéro, par exemple 1.6.0."
            version=${2#v}
            shift
            ;;
        -h | --help)
            aide
            exit 0
            ;;
        *) echouer "Option inconnue, $1." "Options possibles, --version, --dev et --help." ;;
    esac
    shift
done

if [[ -n $version && ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echouer "Numéro de version invalide, $version." "Forme attendue, 1.6.0."
fi
if [[ -n $version && $mode == dev ]]; then
    echouer "--version et --dev s'excluent."
fi
# Un compte root ouvert directement, comme dans un conteneur, installe pour lui.
if [[ -n ${SUDO_USER:-}${DOAS_USER:-} ]]; then
    echouer "Relancer ce script sans sudo." "Warden s'installe pour votre compte, sans droits d'administration."
fi

travail=$(mktemp -d)
trap 'rm -rf -- "$travail"' EXIT

telecharger() {
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --connect-timeout 15 -o "$2" "$1"
    else
        wget -q --https-only --tries=3 --timeout=30 -O "$2" "$1"
    fi
}

empreinte() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

installer_publiee() {
    local systeme architecture nom sommes lignes attendue obtenue
    case $(uname -s) in
        Linux) systeme=linux ;;
        Darwin) systeme=darwin ;;
        *) echouer "Système non pris en charge, $(uname -s)." ;;
    esac
    case $(uname -m) in
        x86_64 | amd64) architecture=amd64 ;;
        arm64 | aarch64) architecture=arm64 ;;
        *) echouer "Architecture non prise en charge, $(uname -m)." "Warden est publié pour x86-64 et ARM 64 bits." ;;
    esac
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        echouer "curl et wget sont introuvables." "Installer l'un des deux avec le gestionnaire de paquets du système."
    fi
    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        echouer "sha256sum et shasum sont introuvables, l'empreinte ne peut pas être vérifiée." "Installer le paquet coreutils."
    fi

    sommes=$depot/releases/latest/download/SHA256SUMS
    if [[ -n $version ]]; then
        sommes=$depot/releases/download/v$version/SHA256SUMS
    fi
    telecharger "$sommes" "$travail/SHA256SUMS" ||
        echouer "Téléchargement impossible." "$sommes" "Vérifier la connexion, et que cette version existe."

    # Le nom du binaire porte la version, la liste d'empreintes la donne donc.
    lignes=$(grep -E "^[0-9a-f]{64} [ *]warden_[0-9]+\.[0-9]+\.[0-9]+_${systeme}_${architecture}\$" "$travail/SHA256SUMS" || true)
    if [[ -z $lignes || $lignes == *$'\n'* ]]; then
        echouer "La liste d'empreintes ne contient pas ce qui est attendu." "$sommes"
    fi
    attendue=${lignes%% *}
    nom=${lignes##*[ *]}
    if [[ -z $version ]]; then
        version=${nom#warden_}
        version=${version%%_*}
    fi

    printf '%sTéléchargement de Warden %s%s\n' "$DOUX" "$version" "$FIN"
    telecharger "$depot/releases/download/v$version/$nom" "$travail/warden" ||
        echouer "Téléchargement impossible." "$depot/releases/download/v$version/$nom"
    obtenue=$(empreinte "$travail/warden")
    if [[ $obtenue != "$attendue" ]]; then
        echouer "L'empreinte du binaire ne correspond pas, il n'est pas installé." "Attendue $attendue" "Obtenue  $obtenue"
    fi

    # La page de manuel existe depuis la 1.9.0.
    attendue=$(grep -E '^[0-9a-f]{64} [ *]warden\.1$' "$travail/SHA256SUMS" | cut -d ' ' -f 1 || true)
    if [[ -n $attendue ]]; then
        telecharger "$depot/releases/download/v$version/warden.1" "$travail/warden.1" ||
            echouer "Téléchargement impossible." "$depot/releases/download/v$version/warden.1"
        obtenue=$(empreinte "$travail/warden.1")
        if [[ $obtenue != "$attendue" ]]; then
            echouer "L'empreinte du manuel ne correspond pas, rien n'est installé." "Attendue $attendue" "Obtenue  $obtenue"
        fi
    fi

    attendu="Warden $version par Terry PASSAVE"
    precision="Version publiée, empreinte vérifiée, $systeme $architecture"
    mise_a_jour="relancer ./installer.sh"
}

installer_dev() {
    local racine cache
    racine=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    grep -qx 'module github.com/terrypsv/Warden' "$racine/go.mod" 2>/dev/null ||
        echouer "--dev se lance depuis un clone de Warden." "Dossier lu, $racine"
    command -v go >/dev/null 2>&1 ||
        echouer "Go est introuvable, --dev en a besoin." "L'installer depuis https://go.dev/dl/, puis relancer ce script."

    cache=${XDG_CACHE_HOME:-$HOME/.cache}/warden
    mkdir -p -- "$cache"
    # La commande recompile à chaque appel, Go ne refait que ce qui a changé.
    {
        printf '#!/usr/bin/env bash\n# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.\n'
        printf 'go build -C %q -o %q ./cmd/warden || exit 2\n' "$racine" "$cache/warden-dev"
        printf 'exec %q "$@"\n' "$cache/warden-dev"
    } >"$travail/warden"
    ln -s -- "$racine/docs/warden.1" "$travail/warden.1"

    attendu="Warden dev par Terry PASSAVE"
    precision="Mode développement, lié à ce clone, $(go env GOVERSION)"
    mise_a_jour="git pull suffit, la commande suit ce clone"
}

if [[ $mode == dev ]]; then installer_dev; else installer_publiee; fi

chmod 755 "$travail/warden"
if ! reponse=$("$travail/warden" --version 2>&1) || [[ $reponse != "$attendu" ]]; then
    echouer "La commande ne répond pas comme prévu, elle n'est pas installée." "Attendu $attendu" "Obtenu  ${reponse:-rien}"
fi
mkdir -p -- "$dossier"
# Copie à côté puis renommage, une commande en cours d'usage n'est pas abîmée.
cp -- "$travail/warden" "$commande.nouveau"
mv -f -- "$commande.nouveau" "$commande"
retrait="rm ~/.local/bin/warden"
rm -f -- "$manuel"
if [[ -e $travail/warden.1 ]]; then
    mkdir -p -- "$(dirname -- "$manuel")"
    cp -P -- "$travail/warden.1" "$manuel"
    retrait="$retrait ~/.local/share/man/man1/warden.1"
fi

ligne() { printf '    %s%-18s%s %s\n' "$CYAN" "$1" "$FIN" "$2"; }

largeur=${#precision}
[[ ${#reponse} -gt $largeur ]] && largeur=${#reponse}
largeur=$((largeur + 2))
printf '\n  %s┌%*s┐%s\n' "$CYAN" "$largeur" '' "$FIN"
printf '    %s%s%s\n' "$GRAS" "$reponse" "$FIN"
printf '    %s%s%s\n' "$DOUX" "$precision" "$FIN"
printf '  %s└%*s┘%s\n\n' "$CYAN" "$largeur" '' "$FIN"
ligne 'warden validate' 'contrôle la matrice de zones'
ligne 'warden verify' 'mesure et compare à la matrice'
ligne 'warden discover' 'cherche les services non déclarés'
ligne 'warden help' 'toutes les commandes'
printf '\n    Mise à jour   %s\n' "$mise_a_jour"
printf '    Retrait       %s\n' "$retrait"

hash -r
vue=$(command -v warden || true)
if [[ -z $vue ]]; then
    fichier="~/.bashrc"
    [[ ${SHELL:-} == */zsh ]] && fichier="~/.zshrc"
    printf '\n  %sLe dossier ~/.local/bin manque au PATH. Lancer cette ligne, puis rouvrir le terminal.%s\n' "$JAUNE" "$FIN"
    printf "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> %s\n" "$fichier"
elif [[ ! $vue -ef $commande ]]; then
    printf '\n  %sUne autre commande passe avant celle-ci dans le PATH, %s (%s).%s\n' "$JAUNE" "$vue" "$("$vue" version 2>/dev/null || printf 'version inconnue')" "$FIN"
    printf '  La retirer, ou placer ~/.local/bin plus tôt dans le PATH.\n'
fi
printf '\n'
