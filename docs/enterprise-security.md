# MISP42 e Threat Intelligence nativa di Splunk ES

Il fork **6.1.1** estende [MISP42 6.1.0](https://github.com/remg427/misp42splunk/tree/b4ca7c61a5b1c9c7db4482b6b04823599f6258ad) per la [issue #286](https://github.com/remg427/misp42splunk/issues/286). Mantiene l'ID `misp42splunk`. L'installazione aggiorna l'add-on esistente sul search head.

Il flusso usa il framework **Threat Intelligence nativo** di Enterprise Security. La modalità Threat Intelligence Management (Cloud) ha un percorso di importazione diverso e qui è esclusa.

## Attivazione in collaudo

1. Verifica che il search head ES offra **Python 3.13**, richiesto da `commands.conf` del ramo 6.1.0. Verifica il KV Store, i moduli ES `threatlist` e `threat_intelligence_manager`, i dati CIM e l'accesso a MISP. Il ramo di partenza indica MISP 2.5.40 o successivo.
2. Conserva una copia ripristinabile della versione installata, di `local/`, dei permessi e dei dati KV secondo la procedura Splunk del tuo ambiente. Prova prima l'aggiornamento su un search head di collaudo. In un search head cluster usa il deployer e controlla le policy di conservazione dei lookup.
3. Genera il pacchetto con `python3 tools/build_es.py`. In **Manage Apps → Install app from file** scegli `dist/misp42splunk-6.1.1.tgz` e l'opzione di aggiornamento dell'app esistente. Segui l'eventuale richiesta di riavvio. Il file `misp42splunk-6.1.0.tgz` nella radice del repository contiene la versione originale.
4. In **MISP42 → Configuration → Enterprise Security** inserisci uno o più nomi già presenti in **MISP instances**, separati da virgole. Il valore iniziale è `default_misp`. La chiave API resta nel credential store di MISP42. Abilita la verifica TLS nelle istanze. Scegli i filtri in base alle autorizzazioni di condivisione del SOC e salva.
5. Con l'account destinato alla sincronizzazione, apri Search in MISP42 e prova l'anteprima qui sotto. Il comando esegue richieste di lettura a MISP. Nessuno dei due comandi di anteprima scrive nei lookup.

```spl
| mispessync
| stats count by misp_instance ioc_type
```

Per isolare una singola istanza puoi eseguire `| mispgetioc misp_instance=default_misp last=1d output=es`. Questa seconda anteprima usa i parametri della ricerca, indipendentemente dai filtri della scheda ES.

## Collegare le cinque sorgenti native

In **Settings → Searches, reports, and alerts** filtra per app `misp42splunk`. Tutti i nuovi job e input partono disabilitati.

1. Abilita **MISP42 - Refresh ES indicators** e verifica un'esecuzione completata. Per un primo caricamento immediato puoi eseguirne la SPL nel contesto dell'app. Il refresh sostituisce solo il KV Store dedicato `misp42_es_ioc`.
2. Abilita le ricerche **MISP42 - Export … intel** per le famiglie che usi. Esegui un primo export e controlla le righe con `| inputlookup misp42_es_ip_intel | head 10`, cambiando il nome per gli altri feed. Le vecchie ricerche `MISP_*_intel_last1d` sono indipendenti.
3. In **ES 8.5 → Configure → Threat intelligence → Data sources** abilita le sorgenti corrispondenti definite in [inputs.conf](../package/default/inputs.conf). Su ES 7 il menu è **Configure → Data Enrichment → Threat Intelligence Management**. Se il pannello non mostra le definizioni dell'add-on, verifica prima la configurazione effettiva. Puoi attivarle in `local/inputs.conf` di MISP42 impostando `disabled = 0` solo nelle stanze richieste. Se il deployment richiede la creazione in ES, lascia disattivata la copia in MISP42 e usa **+ Data source** con tipo `threatlist`, **Is Threat Intelligence** attivo e URL della tabella. Registra ciascuna sorgente una sola volta.
4. Verifica le ricerche native di **Threat Matching** e la disponibilità dei dati CIM per ciascun campo. Per il solo matching nativo lascia disabilitate le cinque regole aggiuntive `MISP42 - … - Rule`.

| Attributi MISP | URL della definizione lookup | Collezione ES | Campi di match |
| --- | --- | --- | --- |
| `ip-src`, `ip-dst`, componente IP di `domain\|ip` | `lookup://misp42_es_ip_intel` | `ip_intel` | `ip` |
| `domain`, `hostname`, componente dominio di `domain\|ip` | `lookup://misp42_es_domain_intel` | `ip_intel` | `domain` |
| `url`, `user-agent` | `lookup://misp42_es_http_intel` | `http_intel` | `url`, `http_user_agent` |
| `filename`, `md5`, `sha1`, `sha256`, `sha512` e i rispettivi composti con filename | `lookup://misp42_es_file_intel` | `file_intel` | `file_name`, `file_hash` |
| `email-src`, `email-subject` | `lookup://misp42_es_email_intel` | `email_intel` | `src_user`, `subject` |

Ogni [CSV](../package/lookups) contiene un indicatore per riga. I campi di match non valorizzati restano vuoti. Il campo `description` identifica istanza, evento e UUID dell'attributo e include il link HTTPS se valido. I dettagli più estesi restano nel KV Store del fork, consultabile da **MISP42 → Enterprise Security**. Seleziona un indicatore per vedere anche UUID dell'evento, descrizione, organizzazione, tag, livello di minaccia, confidenza e intervallo di osservazione se restituiti da MISP.

### Verificare importazione e match

Gli input ES elaborano i CSV in modo asincrono. In **Threat findings** o **Threat Artifacts** cerca per *Intel Source ID*. Un indicatore nel CSV prova l'export. Una riga nella collezione prova l'importazione. Serve poi un evento corrispondente per ottenere una voce in Threat Activity.

```spl
| inputlookup ip_intel
| search threat_key="misp42_es_*" OR description="MISP42 *"
| table threat_key ip domain weight description
```

Ripeti con `http_intel`, `file_intel` ed `email_intel` e i campi della tabella. Nel laboratorio usa un indicatore autorizzato presente sia in MISP sia negli eventi CIM del periodo scelto. Controlla **Threat Activity** dopo il ciclo di matching.

```spl
index=threat_activity earliest=-24h threat_key="misp42_es_*"
| stats count latest(_time) AS last_seen by threat_key threat_match_field threat_match_value
```

Se il deployment assegna un altro `threat_key`, usa quello restituito dalla prima ricerca e adatta i pannelli. Controlla il job scheduler, `threatlist.log` e `threat_intelligence_manager.log`. Anche i permessi su `_internal`, `threat_activity`, `notable` e sulle lookup ES influiscono sulla dashboard.

```spl
index=_internal earliest=-24h sourcetype=scheduler app=misp42splunk savedsearch_name="MISP42 -*"
| stats latest(status) AS status latest(result_count) AS results latest(_time) AS last_run by savedsearch_name
```

## Filtri e ciclo di vita

- Il profilo ES impone `published=true`, `to_ids=true`, `deleted=false` e warning list attive. I filtri per tag includono tassonomie e TLP. Le inclusioni sono in OR, le esclusioni in NOT. I campi vuoti non pongono limiti aggiuntivi. Non viene dedotto alcun permesso di condivisione dal TLP.
- Il peso configurato è compreso fra 1 e 100, con valore iniziale 60. La confidenza viene da MISP, se disponibile. Per la decadenza imposta l'ID di un modello MISP presente nelle istanze selezionate e, facoltativamente, la soglia 0–100.
- La finestra predefinita è di 30 giorni dalla pubblicazione dell'evento. Puoi filtrare per organizzazioni, tipi e livello di minaccia. Il campo JSON consente `category`, `eventid`, `eventinfo`, `value`, `uuid`, `first_seen`, `last_seen`, `sharinggroup`, `attribute_timestamp` e `object_relation`. Un esempio è `{"category":"Network activity","attribute_timestamp":"7d"}`. Il JSON è passato a MISP come dati.
- Il refresh completo parte al minuto 02 di ogni ora. Riconcilia tutte le istanze selezionate, elimina dal prossimo snapshot gli attributi ritirati, scaduti o usciti dai filtri e deduplica per tipo e valore. Per i duplicati mantiene il contesto dell'attributo modificato più di recente e il conteggio delle fonti. La validità di un indicatore rimane se è ancora fornito da un'altra fonte.
- **MISP42 - Update changed ES indicators** è facoltativo. Al minuto 32 legge le modifiche dell'ultima ora con `| mispessync changed_since=1h`. Inserisce o aggiorna le chiavi nuove o più recenti. Revoche, vecchi valori, cambi ai filtri e conteggi esatti delle fonti vengono riconciliati dal successivo refresh completo. Mantieni attivo il refresh completo.
- Gli export dei cinque CSV sono scaglionati ai minuti 22–26 e 52–56. ES ha un intervallo configurato di 1800 secondi. Modifica i cron nelle ricerche salvate e gli intervalli nelle sorgenti per adeguarli ai volumi e ai tempi di elaborazione. Evita la sovrapposizione delle due scritture KV e degli export. In Splunk, una scrittura KV interrotta o concorrente può risultare parziale.
- Se una singola istanza fallisce, il conteggio MISP non coincide, una pagina si ripete o un limite di MISP42 interrompe la lettura, il comando si ferma prima di emettere il primo record. Verifica i limiti REST del ruolo MISP, eventuali modifiche durante l'import e i limiti globali dell'add-on. Riduci la finestra se il volume è eccessivo. Un risultato **valido e vuoto** produce il solo marcatore `ioc_type=empty`, escluso dai feed.
- Gli export e le regole del fork ignorano righe più vecchie di 7200 secondi tramite la macro `misp42_es_ttl`. L'export di una famiglia vuota crea un file vuoto. Se l'export smette di girare, il file precedente rimane su disco. Monitora anche le pianificazioni. **ES gestisce autonomamente la retention delle copie importate**. Verifica le policy di scadenza e pulizia in ES. Il fork non cancella né sovrascrive le collezioni native condivise.

## Accessi e limiti

Il proprietario del refresh deve poter eseguire ricerche pianificate, leggere le credenziali tramite `list_storage_passwords` e scrivere nella cache. Gli export richiedono lettura del KV e scrittura dei CSV. Le ACL iniziali riservano la configurazione operativa e le scritture ad `admin` e `sc_admin`. Per un account tecnico dedicato adegua le ACL in `metadata/local.meta` e verifica i permessi effettivi. Le lookup sono leggibili anche da `ess_admin` ed `ess_analyst`. Verifica che l'identità di esecuzione dei moduli ES possa leggerle. Limita la distribuzione dei CSV nel knowledge bundle e l'accesso agli indici ES in base alla sensibilità degli indicatori.

Le regole CIM opzionali producono un notable/finding di severità media per le corrispondenze su IP, DNS, URL, hash e mittente. Usano una finestra di 15 minuti con cinque minuti di ritardo e possono generare doppioni rispetto al matching nativo. Il confronto è esatto, senza wildcard, CIDR o suffissi DNS. Gli IPv6 devono avere la forma compressa canonica. Le regole non scrivono in MISP. Le azioni esistenti per creare eventi o registrare sighting restano indipendenti. La configurazione RBA appartiene alla policy ES locale.

## Build, test e ripristino

```sh
python3 -m pip install -r tests/requirements-test.txt
python3 -m pytest -q
python3 tools/build_es.py
```

Esegui i test in un ambiente virtuale. La build offline verifica l'hash del pacchetto originale, conserva il runtime UCC 6.6.0 e include solo i file rivisti del fork e le intestazioni CSV. Il controllo automatico degli aggiornamenti Splunkbase è disattivato per questa build. Segui le nuove versioni upstream e rivalida le modifiche. I test simulano il trasporto HTTP e usano l'SDK Splunk incluso. La prova finale richiede un search head con ES e MISP reali.

Per tornare indietro disattiva prima le sorgenti del fork e i job `MISP42 - …`, ripristina la versione salvata e la sua configurazione tramite la procedura di deployment. Verifica con l'amministratore ES l'eventuale rimozione dei soli indicatori identificati dalle sorgenti `misp42_es_*`. Conserva gli altri feed e lo storico degli alert.

## Riferimenti

- [Sorgenti Threat Intelligence native di ES 8.5](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/add-new-threat-intelligence-sources-in-splunk-enterprise-security)
- [Tipi di indicatore e intestazioni CSV](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.5/threat-intelligence/supported-types-of-threat-intelligence-in-splunk-enterprise-security)
- [Lookup personalizzate in ES 7.2](https://help.splunk.com/en/splunk-enterprise-security-7/administer/7.2/threat-intelligence/add-threat-intelligence-with-a-custom-lookup-file-in-splunk-enterprise-security)
- [Esempio Splunk TA-misp_es](https://github.com/splunk/TA-misp_es/tree/f04e8e9a93bff7caa2524087ef16ee1f37a56761)
