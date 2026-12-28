#!/usr/bin/env bash
# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
#
# Écrit les notes d'une version, tirées de CHANGELOG.md. Une version absente du
# journal arrête la publication.

set -euo pipefail

version=${1:?version attendue, par exemple 1.7.1}
journal=$(dirname -- "$0")/../CHANGELOG.md

section=$(awk -v titre="## $version - " '
    index($0, titre) == 1 { dedans = 1; next }
    dedans && (/^## / || /^\[[0-9]/) { exit }
    dedans
' "$journal")
if [[ -z ${section//[[:space:]]/} || $section == *'{{'* ]]; then
    printf 'La version %s manque dans CHANGELOG.md, ou sa section est incomplète.\n' "$version" >&2
    exit 1
fi

printf '%s\n\n' "$section"
cat <<NOTES
### Vérifier cette publication

\`\`\`bash
gh attestation verify warden_${version}_linux_amd64 --repo terrypsv/Warden
\`\`\`

Le détail est dans la section Vérifier du README.
NOTES
