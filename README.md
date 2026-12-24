# SSH Brute Force Detector

Strumento difensivo didattico: analizza un `auth.log` e segnala gli IP con troppi
login SSH falliti in una finestra di tempo. Solo libreria standard di Python (3.9+).

## Uso

```bash
python detector.py sample/auth.log
python detector.py sample/auth.log --threshold 3 --window 30 --json
```

## Test

```bash
python -m unittest discover -v
```

## Scelte tecniche
- Finestra scorrevole per IP, per non sommare errori lontani nel tempo.
- Il nome utente è controllato da chi attacca: la regex prende l'IP dalla fine
  della riga, così non si può far accusare un altro indirizzo.

## Limiti noti
- Legge solo il formato syslog classico (non journald o timestamp ISO).
- Considera solo i fallimenti di tipo `Failed password`.
- Presuppone righe in ordine cronologico, senza cambio d'anno.
- Non vede gli attacchi lenti o distribuiti su molti IP.
- Tiene in memoria i dati di ogni IP: non è pensato per log enormi.

I dati in `sample/` sono inventati (IP riservati alla documentazione).
