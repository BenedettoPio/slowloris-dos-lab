#!/usr/bin/env python3
"""
slowloris_proxy.py — Proxy anti-Slowloris
------------------------------------------
Ascolta sulla porta 8080, filtra connessioni sospette
(rate limiting per IP + timeout aggressivi),
e forwarda il traffico legittimo ad Apache sulla porta 80.

Uso:
    sudo python3 slowloris_proxy.py

iptables (da eseguire prima di avviare il proxy):
    sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
    sudo iptables -A INPUT -p tcp --dport 8080 -j ACCEPT
    sudo iptables -A INPUT -p tcp --dport 80 -j ACCEPT
"""

import socket
import threading
import time
import logging
import sys

# ─────────────────────────────────────────────
#  CONFIGURAZIONE
# ─────────────────────────────────────────────

PROXY_HOST       = "0.0.0.0"   # interfaccia su cui ascolta il proxy
PROXY_PORT       = 8080         # porta in ingresso (traffico reindirizzato qui da iptables)
APACHE_HOST      = "127.0.0.1"  # destinazione — Apache in ascolto sulla 80
APACHE_PORT      = 80

# Timeout aggressivi anti-Slowloris
HEADER_TIMEOUT   = 5            # secondi massimi per ricevere gli header completi
BODY_TIMEOUT     = 10           # secondi massimi per ricevere il body
FORWARD_TIMEOUT  = 30           # timeout per la connessione verso Apache

# Rate limiting per IP
MAX_CONN_PER_IP  = 20           # connessioni simultanee massime per singolo IP
BAN_THRESHOLD    = 30           # nuove connessioni in BAN_WINDOW secondi prima del ban
BAN_WINDOW       = 10           # finestra temporale in secondi
BAN_DURATION     = 60           # secondi di ban per IP sospetto

# ─────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("proxy")

# ─────────────────────────────────────────────
#  STATO GLOBALE (thread-safe con lock)
# ─────────────────────────────────────────────

lock = threading.Lock()

# { ip: int } — connessioni attive per IP
active_connections = {}

# { ip: [timestamp, timestamp, ...] } — storia connessioni per rate limiting
connection_history = {}

# { ip: float } — IP bannati con timestamp di scadenza
banned_ips = {}

# Contatori statistiche
stats = {
    "total":    0,
    "blocked":  0,
    "timeout":  0,
    "forwarded": 0,
}

# ─────────────────────────────────────────────
#  FUNZIONI DI CONTROLLO IP
# ─────────────────────────────────────────────

def is_banned(ip):
    """Controlla se l'IP è bannato. Rimuove il ban se scaduto."""
    with lock:
        if ip in banned_ips:
            if time.time() < banned_ips[ip]:
                return True
            else:
                del banned_ips[ip]
                log.info(f"[UNBAN] {ip} — ban scaduto")
    return False


def register_connection(ip):
    """
    Registra una nuova connessione per l'IP.
    Ritorna False se l'IP supera i limiti (ban o troppe connessioni simultanee).
    """
    now = time.time()
    with lock:
        # — Controlla connessioni simultanee —
        active = active_connections.get(ip, 0)
        if active >= MAX_CONN_PER_IP:
            log.warning(f"[BLOCK] {ip} — troppe connessioni simultanee ({active}/{MAX_CONN_PER_IP})")
            stats["blocked"] += 1
            return False

        # — Controlla rate (nuove connessioni nella finestra temporale) —
        history = connection_history.get(ip, [])
        # Mantieni solo i timestamp dentro la finestra
        history = [t for t in history if now - t < BAN_WINDOW]
        history.append(now)
        connection_history[ip] = history

        if len(history) > BAN_THRESHOLD:
            banned_ips[ip] = now + BAN_DURATION
            stats["blocked"] += 1
            log.warning(f"[BAN]   {ip} — {len(history)} connessioni in {BAN_WINDOW}s → ban per {BAN_DURATION}s")
            return False

        # — Registra connessione attiva —
        active_connections[ip] = active + 1
        stats["total"] += 1
        return True


def release_connection(ip):
    """Decrementa il contatore connessioni attive per l'IP."""
    with lock:
        if ip in active_connections:
            active_connections[ip] = max(0, active_connections[ip] - 1)


def print_stats():
    """Stampa statistiche ogni 10 secondi."""
    while True:
        time.sleep(10)
        with lock:
            banned = len(banned_ips)
            active = sum(active_connections.values())
        log.info(
            f"[STATS] totale={stats['total']} | "
            f"forwarded={stats['forwarded']} | "
            f"bloccati={stats['blocked']} | "
            f"timeout={stats['timeout']} | "
            f"IP bannati={banned} | "
            f"conn. attive={active}"
        )

# ─────────────────────────────────────────────
#  GESTIONE SINGOLA CONNESSIONE CLIENT
# ─────────────────────────────────────────────

def receive_headers(client_sock, ip):
    """
    Riceve gli header HTTP dal client entro HEADER_TIMEOUT secondi.
    Questa è la difesa principale contro Slowloris:
    se il client non manda gli header completi in tempo → drop.
    Ritorna i dati ricevuti oppure None in caso di timeout/errore.
    """
    client_sock.settimeout(HEADER_TIMEOUT)
    data = b""
    try:
        while b"\r\n\r\n" not in data:
            chunk = client_sock.recv(4096)
            if not chunk:
                return None
            data += chunk
            # Protezione contro header infiniti
            if len(data) > 65536:
                log.warning(f"[DROP]  {ip} — header troppo grande")
                return None
        return data
    except socket.timeout:
        stats["timeout"] += 1
        log.warning(f"[TIMEOUT] {ip} — header incompleti dopo {HEADER_TIMEOUT}s (Slowloris?)")
        return None
    except Exception as e:
        log.debug(f"[ERR]   {ip} — {e}")
        return None


def forward_to_apache(client_sock, ip, header_data):
    """
    Apre una connessione verso Apache sulla porta 80,
    inoltra i dati del client e rimanda la risposta al client.
    """
    try:
        apache_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        apache_sock.settimeout(FORWARD_TIMEOUT)
        apache_sock.connect((APACHE_HOST, APACHE_PORT))

        # Invia gli header già ricevuti ad Apache
        apache_sock.sendall(header_data)

        # Relay bidirezionale: client ↔ Apache
        client_sock.settimeout(BODY_TIMEOUT)
        apache_sock.settimeout(BODY_TIMEOUT)

        def relay(src, dst, label):
            try:
                while True:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    dst.sendall(chunk)
            except Exception:
                pass
            finally:
                try: dst.shutdown(socket.SHUT_WR)
                except Exception: pass

        # Due thread: client→Apache e Apache→client
        t1 = threading.Thread(target=relay, args=(client_sock, apache_sock, "C→A"), daemon=True)
        t2 = threading.Thread(target=relay, args=(apache_sock, client_sock, "A→C"), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        with lock:
            stats["forwarded"] += 1

    except Exception as e:
        log.debug(f"[ERR]   {ip} — forward fallito: {e}")
    finally:
        try: apache_sock.close()
        except Exception: pass


def handle_client(client_sock, addr):
    """Thread principale per ogni connessione in ingresso."""
    ip = addr[0]

    try:
        # 1. Controlla ban
        if is_banned(ip):
            log.info(f"[DROP]  {ip} — IP bannato")
            return

        # 2. Controlla rate limiting e connessioni simultanee
        if not register_connection(ip):
            return

        log.debug(f"[CONN]  {ip} — connessione accettata")

        # 3. Ricevi header con timeout aggressivo (difesa Slowloris)
        header_data = receive_headers(client_sock, ip)
        if header_data is None:
            return

        # 4. Forwarda ad Apache
        forward_to_apache(client_sock, ip, header_data)

    finally:
        release_connection(ip)
        try: client_sock.close()
        except Exception: pass

# ─────────────────────────────────────────────
#  MAIN — AVVIO PROXY
# ─────────────────────────────────────────────

def main():
    log.info("=" * 55)
    log.info(" slowloris_proxy.py — Proxy anti-Slowloris")
    log.info("=" * 55)
    log.info(f" Ascolto su  : {PROXY_HOST}:{PROXY_PORT}")
    log.info(f" Forwarding a: {APACHE_HOST}:{APACHE_PORT}")
    log.info(f" Header timeout : {HEADER_TIMEOUT}s")
    log.info(f" Max conn/IP    : {MAX_CONN_PER_IP}")
    log.info(f" Ban threshold  : {BAN_THRESHOLD} conn in {BAN_WINDOW}s")
    log.info(f" Ban duration   : {BAN_DURATION}s")
    log.info("=" * 55)

    # Thread statistiche
    threading.Thread(target=print_stats, daemon=True).start()

    # Server socket
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((PROXY_HOST, PROXY_PORT))
    except PermissionError:
        log.error("Porta 8080 richiede privilegi. Usa: sudo python3 slowloris_proxy.py")
        sys.exit(1)

    server.listen(512)
    log.info(f"Proxy in ascolto su porta {PROXY_PORT}...")

    try:
        while True:
            try:
                client_sock, addr = server.accept()
                t = threading.Thread(
                    target=handle_client,
                    args=(client_sock, addr),
                    daemon=True
                )
                t.start()
            except Exception as e:
                log.error(f"Errore accept: {e}")
    except KeyboardInterrupt:
        log.info("Proxy fermato.")
    finally:
        server.close()


if __name__ == "__main__":
    main()
