#!/usr/bin/env bash
# Livello 1 (rete) della difesa in profondita anti-Slowloris.
# Filtra il traffico prima di Apache e reindirizza la porta 80 verso il
# proxy applicativo (slowloris_proxy.py) in ascolto sulla 8080.
#
# Nelle distribuzioni recenti iptables e un wrapper di nftables:
# verifica le regole risultanti con  sudo nft list ruleset
set -e

# Abilita l'IP forwarding del kernel
sudo sysctl -w net.ipv4.ip_forward=1

# Accetta solo il TCP verso la porta 80, scarta il resto
sudo iptables -A FORWARD -p tcp --dport 80 -j ACCEPT
sudo iptables -A FORWARD -j DROP

# Reindirizza il traffico dalla porta 80 alla 8080 (dove ascolta il proxy)
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080

# Consenti il traffico in ingresso verso proxy (8080) e Apache (80)
sudo iptables -A INPUT -p tcp --dport 8080 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 80 -j ACCEPT
