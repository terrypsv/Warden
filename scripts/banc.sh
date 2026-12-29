#!/usr/bin/env bash
# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
#
# Joue une campagne complète sur un réseau jetable, quatre zones reliées par un
# routeur qui filtre avec nftables, et contrôle ce que Warden en dit. Rien ne
# touche au réseau de la machine : tout vit dans des espaces réseau, supprimés à
# la fin.
#
#   sudo bash scripts/banc.sh ./warden

set -euo pipefail

if [[ $# -ne 1 || ! -x $1 ]]; then
    printf 'Usage : sudo bash scripts/banc.sh <binaire warden>\n' >&2
    exit 1
fi
if [[ $(id -u) -ne 0 ]]; then
    printf 'Les espaces réseau demandent root. Relancer avec sudo.\n' >&2
    exit 1
fi
for outil in ip nft python3; do
    command -v "$outil" >/dev/null || {
        printf '%s est introuvable, le banc en a besoin.\n' "$outil" >&2
        exit 1
    }
done

warden=$(realpath -- "$1")
travail=$(mktemp -d)
zones=(usine bureau serveurs coffre)

nettoyer() {
    local espace
    for espace in "${zones[@]}" routeur; do
        ip netns pids "wb-$espace" 2>/dev/null | xargs -r kill 2>/dev/null || true
        ip netns del "wb-$espace" 2>/dev/null || true
    done
    rm -rf -- "$travail"
}
trap nettoyer EXIT

dans() {
    local espace=$1
    shift
    ip netns exec "wb-$espace" "$@"
}

ip netns add wb-routeur
ip -n wb-routeur link set lo up
dans routeur sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
n=0
for zone in "${zones[@]}"; do
    n=$((n + 1))
    ip netns add "wb-$zone"
    ip -n "wb-$zone" link set lo up
    ip link add eth0 netns "wb-$zone" type veth peer name "zone$n" netns wb-routeur
    ip -n "wb-$zone" addr add "10.91.$n.10/24" dev eth0
    ip -n "wb-$zone" addr add "fd91:$n::10/64" dev eth0 nodad
    ip -n wb-routeur addr add "10.91.$n.1/24" dev "zone$n"
    ip -n wb-routeur addr add "fd91:$n::1/64" dev "zone$n" nodad
    ip -n "wb-$zone" link set eth0 up
    ip -n wb-routeur link set "zone$n" up
    ip -n "wb-$zone" route add default via "10.91.$n.1"
    ip -n "wb-$zone" -6 route add default via "fd91:$n::1"
done

# Trois erreurs courantes sont glissées dans ces règles : l'IPv6 du bureau est
# ouvert en entier, SSH vers les serveurs est resté ouvert, et une base de
# données répond sans être déclarée.
dans routeur nft -f - <<'REGLES'
table inet filtre {
  chain transit {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ip saddr 10.91.1.0/24 ip daddr 10.91.2.0/24 tcp dport 443 accept
    ip6 saddr fd91:1::/64 ip6 daddr fd91:2::/64 accept
    ip saddr 10.91.1.0/24 ip daddr 10.91.3.0/24 tcp dport { 22, 443, 5432 } accept
  }
}
REGLES

cd "$travail"
cat >zones.yaml <<'MATRICE'
version: 1
default: deny
sweep_ports: [22, 445, 3389]

zones:
  - name: usine
    cidr: 10.91.1.0/24
    probe: 10.91.1.10
  - name: bureau
    cidr: 10.91.2.0/24
    probe: 10.91.2.10
    cidr6: fd91:2::/64
    probe6: fd91:2::10
  - name: serveurs
    cidr: 10.91.3.0/24
    probe: 10.91.3.10
    witness: 443
  - name: coffre
    cidr: 10.91.4.0/24
    probe: 10.91.4.10
    attested: allumé, vérifié sur la console

flows:
  - from: usine
    to: bureau
    proto: tcp
    ports: [443]
    action: allow
    comment: portail interne
  - from: usine
    to: serveurs
    proto: tcp
    ports: [443]
    action: allow
    comment: interface de gestion
MATRICE

export LANG=C.UTF-8
echecs=0
attendre() { # code attendu, puis textes attendus, puis -- et la commande
    local code=$1 obtenu=0 sortie texte textes=()
    shift
    while [[ $1 != -- ]]; do
        textes+=("$1")
        shift
    done
    shift
    printf '\n$ warden %s\n' "$*"
    sortie=$(dans usine "$warden" "$@" 2>&1) || obtenu=$?
    printf '%s\n' "$sortie"
    if [[ $obtenu -ne $code ]]; then
        printf 'ÉCHEC du banc : code %d, attendu %d\n' "$obtenu" "$code"
        echecs=$((echecs + 1))
    fi
    for texte in "${textes[@]}"; do
        if [[ $sortie != *"$texte"* ]]; then
            printf 'ÉCHEC du banc : texte absent, %s\n' "$texte"
            echecs=$((echecs + 1))
        fi
    done
}

dans usine "$warden" secret -out campagne.key >/dev/null
cat >base.py <<'BASE'
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.91.3.10", 5432))
s.listen()
while True:
    s.accept()[0].close()
BASE
dans serveurs python3 base.py &
for zone in bureau serveurs coffre; do
    dans "$zone" "$warden" listen -addr 0.0.0.0,:: -ports 22,443,445,3389 \
        -secret-file campagne.key -duration 2m >"$zone.log" 2>&1 &
done
for zone in bureau serveurs coffre; do
    for _ in $(seq 50); do
        [[ $(grep -c 'écoute sur' "$zone.log" || true) -ge 8 ]] && break
        sleep 0.2
    done
done

attendre 0 'Matrice valide' -- validate -matrix zones.yaml
attendre 3 'bureau/ipv6  écouteur prouvé' 'coffre       non prouvé' -- \
    preflight -matrix zones.yaml -from usine -secret-file campagne.key
attendre 3 \
    'usine --:-- bureau/ipv6   3 fuites sur 4, écouteur prouvé' \
    'usine --:-- serveurs   1 fuite sur 4, écouteur prouvé' \
    'usine --|-- bureau   aucun écart sur 4, écouteur prouvé' \
    'usine --|-- coffre   aucun écart sur 3, cible attestée' -- \
    verify -matrix zones.yaml -from usine -listener -secret-file campagne.key -out rapport.json
attendre 3 '1 service hors registre' 'tcp/5432' -- \
    discover -matrix zones.yaml -from usine -to serveurs -ports 443,5432 -secret-file campagne.key

if [[ $(stat -c %a rapport.json) != 600 ]]; then
    printf 'ÉCHEC du banc : le rapport est lisible par d'"'"'autres comptes\n'
    echecs=$((echecs + 1))
fi
if [[ $echecs -ne 0 ]]; then
    printf '\n%d contrôle(s) du banc en échec\n' "$echecs"
    exit 1
fi
printf '\nBanc conforme\n'
