# Slowloris DoS — Attacco e Difesa in Profondità

Esercitazione di laboratorio di **Fondamenti di Cybersecurity**: esecuzione e analisi di un
attacco **Denial of Service applicativo (Layer 7)** di tipo *Slowloris* contro Apache/DVWA,
e progettazione di una **difesa in profondità a tre livelli** in grado di assorbirlo.

Tutte le prove sono state eseguite end-to-end in un **ambiente di laboratorio isolato e
controllato**, su macchine virtuali di proprietà, a scopo esclusivamente didattico.

---

## 1. In breve

| | |
|---|---|
| **Attacco** | Slowloris (Metasploit `auxiliary/dos/http/slowloris`) — CVE-2007-6750, CVE-2010-2227 |
| **Bersaglio** | Apache2 + DVWA (Damn Vulnerable Web Application), porta 80 |
| **Risultato attacco** | Servizio negato con soli **150 socket** e banda trascurabile, da una singola macchina |
| **Difesa** | 3 livelli (rete / applicazione / connessione) + proxy applicativo Python dedicato |
| **Risultato difesa** | Lo stesso attacco viene assorbito: IP attaccante bannato, servizio operativo per gli utenti legittimi |

## 2. Perché Slowloris è insidioso

A differenza degli attacchi volumetrici, Slowloris non satura la banda ma il **numero massimo
di connessioni concorrenti** del web server. Apre molte connessioni e invia header HTTP
**volutamente incompleti**, inviando a intervalli regolari un header parziale per tenere occupati
gli slot del pool. Quando tutti gli slot sono impegnati, gli utenti legittimi non trovano più
disponibilità: il servizio è di fatto negato. Costo dell'attacco: **una sola macchina, nessuna botnet.**

## 3. Ambiente di laboratorio

Due VM **Kali Linux** sulla stessa rete privata `192.168.206.0/24`:

- **Attaccante** `192.168.206.129` — Metasploit Framework
- **Vittima** `192.168.206.130` — Apache2 + DVWA in ascolto sulla porta 80

## 4. Fasi dell'esercitazione

**Fase 0 — Ricognizione e baseline.** `ping` per la connettività, `nmap -sT` (unica porta aperta:
80/tcp), DVWA raggiungibile con HTTP 200, connessioni Apache ESTABLISHED = 0 (stato di riposo).

**Fase 1 — Attacco.** Caricamento del modulo Slowloris in `msfconsole`, `set RHOST 192.168.206.130`
(SOCKETS 150, DELAY 15), avvio. Il pool di Apache passa da poche connessioni a centinaia di processi
occupati: la pagina DVWA, prima HTTP 200, diventa irraggiungibile (*connection reset*). **DoS confermato.**

**Fase 2 — Difesa in profondità.** Tre livelli indipendenti più un proxy applicativo.

## 5. La difesa a tre livelli

### Livello 1 — Rete + proxy applicativo (`nftables` + `slowloris_proxy.py`)
Filtraggio del traffico prima di Apache e redirect verso un proxy anti-Slowloris:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -A FORWARD -p tcp --dport 80 -j ACCEPT
sudo iptables -A FORWARD -j DROP
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
```

`slowloris_proxy.py` ascolta sulla 8080 e, per ogni connessione, `register_connection()` applica:

| Regola | Valore | Effetto |
|---|---|---|
| `HEADER_TIMEOUT` | 5 s | Chiude le connessioni senza header completi entro 5 s |
| `MAX_CONN_PER_IP` | 20 | Blocca il 21° socket dallo stesso IP |
| `BAN_THRESHOLD` | 30 / 10 s | Banna l'IP che apre 30 connessioni in 10 s |
| `BAN_DURATION` | 60 s | L'IP bannato viene droppato per 60 s |

> Codice sorgente del proxy: [`src/slowloris_proxy.py`](src/slowloris_proxy.py)

### Livello 2 — Applicazione (`mod_qos`)
```apache
QS_SrvMaxConn        400
QS_SrvMaxConnClose   380
QS_SrvMaxConnPerIP   20
QS_SrvMinDataRate    150 1200
```

### Livello 3 — Connessione (`mod_reqtimeout`)
Timeout aggressivi sulla ricezione della richiesta: una connessione lasciata a metà — il
comportamento tipico di Slowloris — viene chiusa dal server.
```apache
RequestReadTimeout header=5-20,MinRate=500
RequestReadTimeout body=10,MinRate=500
```

## 6. Risultati

Durante un test sotto attacco, su **35 connessioni** ricevute dal proxy solo **5** sono state
inoltrate ad Apache, **12** bloccate e l'IP attaccante **bannato**, con il servizio sempre
operativo per il traffico legittimo. La prova più convincente è il confronto diretto
**baseline → attacco → difesa**: lo stesso attacco che inizialmente nega il servizio, una volta
applicate le contromisure, viene assorbito senza impatto sugli utenti.

## 7. Contenuto del repository

- `report/` — relazione completa di laboratorio (PDF)
- `slides/` — presentazione del progetto (PDF)
- `docs/` — passaggi dettagliati dell'attacco e traccia della presentazione
- `src/` — **`slowloris_proxy.py`**, il proxy applicativo anti-Slowloris sviluppato per il Livello 1 della difesa
- `config/` — configurazioni della difesa: `firewall.sh` (nftables/iptables, Liv.1), `qos.conf` (mod_qos, Liv.2), `reqtimeout.conf` (mod_reqtimeout, Liv.3)

## 8. Nota etica

Progetto a **scopo didattico**. L'attacco è stato eseguito esclusivamente contro macchine di
proprietà in una rete isolata. Eseguire attacchi DoS contro sistemi di terzi senza autorizzazione
esplicita è illegale.
