# Design: riconciliazione progressiva GIADA con Open WebUI v0.13.5

**Stato:** design approvato dall'utente il 2026-11-25, incluse le soluzioni
successive di review. Il 2026-11-25 l'utente ha modificato la procedura GO:
il GO è automatico solo dopo tutti i gate e vincolato all'hash delle evidenze.

## Intento

Portare il candidato GIADA già riconciliato con Open WebUI v0.12.4 all'upstream
v0.13.5, conservando l'ancestry Git, le personalizzazioni non-analytics e le
garanzie di audit, auth e compatibilità dati. L'integrazione procede per
checkpoint verificabili: ogni checkpoint è un punto di arresto stabile e non
implica l'approvazione del successivo. Dopo l'approvazione del design, il
superamento di tutti i gate e il GO automatico legato al manifest, il flusso previsto crea le
release nei repository `alternasrl/open-webui` e `alternasrl/giada` e pubblica
l'immagine sul repository ACR confermato.

## Decisioni confermate

- Strategia incrementale in un worktree isolato; checkpoint obbligatori:
  upstream `v0.12.5`, `v0.13.0`, `v0.13.4` e `v0.13.5`.
- La custom analytics GIADA viene rimossa; le analytics standard restano quelle
  upstream. Si conservano le altre personalizzazioni GIADA.
- Le release sorgente per entrambi i repository e il push dell'immagine ACR
  fanno parte del flusso futuro richiesto, ma avvengono solo dopo l'approvazione
  del design, il superamento di tutti i gate e il GO automatico legato al manifest.
- Questa revisione produce solo il design: non effettua release, tag, push,
  deploy, test, modifiche applicative o migrazioni.
- `v0.13.4` è confermato dall'utente come checkpoint obbligatorio prima di
  `v0.13.5`. Le note v0.13.5 annunciano una conversione incompatibile dello
  schema chat, batch riprendibili e fix di sicurezza, perciò il gate separa il
  rischio di migrazione dal controllo finale.

## Baseline e riferimenti verificati

Gli SHA delle release upstream sono stati interrogati in sola lettura sul remote
`upstream` il 2026-11-25; non è stato eseguito `fetch` né aggiornato alcun ref
locale. Le ref tag upstream locali non contenevano i checkpoint più recenti.
Le quantità di commit sotto derivano da GitHub Compare API tra gli SHA elencati,
non dai conteggi dei piani storici.

| Ruolo | Ref | Commit |
| --- | --- | --- |
| Candidato GIADA attuale, base del lavoro futuro | `v0.12.4-261028` / `HEAD` | `9293b7b270cf891d28edc57c7062020b92628e6e` |
| Base upstream già integrata nel candidato | `upstream/v0.12.4` | `33c1978d5bad52a31df75ea55143025dfad18d16` |
| Target checkpoint | `upstream/v0.12.5` | `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` |
| Target checkpoint | `upstream/v0.13.0` | `c38885a1a737da4968f157092f304f3b5481d0bf` |
| Checkpoint confermato | `upstream/v0.13.4` | `0666e59d26a4d056e0bacee41742486badd71cf8` |
| Target finale | `upstream/v0.13.5` | `926f826eaef6179c092a936eede6c7363e425975` |

Il merge-base locale fra il candidato e `v0.12.4` è `33c1978d5bad52a31df75ea55143025dfad18d16`.
Il confronto upstream conferma che `v0.12.4` è antenato dei tag successivi.
Il percorso `v0.12.4` → `v0.13.5` contiene **1.298 commit upstream**. I delta
tra checkpoint consecutivi, verificati separatamente, sono:

| Da → a | Commit upstream |
| --- | ---: |
| `v0.12.4` → `v0.12.5` | 99 |
| `v0.12.5` → `v0.13.0` | 194 |
| `v0.13.0` → `v0.13.1` | 291 |
| `v0.13.1` → `v0.13.2` | 5 |
| `v0.13.2` → `v0.13.3` | 21 |
| `v0.13.3` → `v0.13.4` | 330 |
| `v0.13.4` → `v0.13.5` | 358 |

Il delta applicativo misurato nel worktree pulito del candidato, limitato a
`backend/open_webui`, `src` e `docker-compose.yaml` rispetto al tag upstream
v0.12.4, è **48 file, +8.956/−106 righe**. Include test e migrazioni, non è una
misura di sole righe runtime. Esclude documentazione, patch archiviate e altri
artefatti; non va sostituito con conteggi dei documenti precedenti.

Il target `v0.13.5` è stato pubblicato il 2026-11-25. Le sue note di release
segnalano una conversione dello schema dei messaggi di chat sui dati esistenti,
con incompatibilità tra versioni vecchie e nuove durante l'upgrade, elaborazione
in batch e ripresa dopo interruzione. Segnalano inoltre correzioni di sicurezza,
un rinnovo OAuth per tool MCP e impostazioni TLS Qdrant. Questo è il motivo
concreto per introdurre un gate v0.13.4 e per trattare la migrazione chat come
gate distinto, non come una normale verifica del solo grafo Alembic.

## Personalizzazioni da preservare o escludere

L'inventario iniziale è il candidato v0.12.4 corrente, non la lista storica di
patch da riprodurre. Il riferimento di dettaglio è
`docs/reconciliation/2026-10-28-reconcile-v0.12.4.md` e il ledger
`patches/integration-v0.12.4-decisions.md`; le decisioni in questi artefatti
vanno ricontrollate contro i tree dei nuovi target.

**Preservare/adattare:**

- **Audit NIS2:** `setup_access_logging(app)`, ordine dei middleware, catalogo
  semantico delle route, actor/outcome/correlation ID, invalidazione cache e
  audit delle automazioni. Adattare catalogo e middleware alle route realmente
  montate a ogni checkpoint. Redigere credenziali, token, claim OIDC completi,
  body di autenticazione, query di ricerca, contenuti chat e ciphertext.
- **Auth/OAuth:** MFA/OIDC/SCIM e guard amministrativi custom ancora applicabili;
  invalidare la cache OAuth solo dopo persistenza riuscita e non segnalare
  successo prima del completamento di challenge/callback. Integrare i nuovi
  contratti upstream per session stamp, revoca e rinnovo token.
- **Automazioni:** conservare audit di trigger manuali e schedulati, identità
  e session stamp dei token, rifiuto di owner revocati/inattivi e scheduler
  upstream.
- **MCP e retrieval:** preservare la compatibilità MCP necessaria al client
  target; mantenere `trust_env` configurato, verifica SSRF/SSL, header upstream
  e chiusura di risposte/sessioni di probe su successo ed errore.
- **Audio e accesso:** mantenere la validazione/auth audio e i guard
  amministrativi finché le verifiche dimostrino che restano pertinenti.
- **Frontend:** mantenere il salvataggio delle connessioni OpenAI/Ollama
  soltanto dopo persistenza riuscita e il fallback dei messaggi d'errore HTTP
  non-JSON, seguendo i contratti upstream aggiornati.
- **Configurazione e documentazione operative:** rivalutare le impostazioni
  audit/OIDC in `docker-compose.yaml`, le regole `.gitignore`, le istruzioni
  repository-specifiche e il changelog. Conservare solo i delta ancora
  applicabili, aggiornandoli senza sovrascrivere i contenuti upstream.

**Escludere dalla superficie runtime:**

- Prompt Insights, routing analytics e metriche, endpoint, UI, test e chiavi
  i18n custom correlate. Le API, UI, contatori e traduzioni standard devono
  corrispondere al target upstream, senza modifiche custom residue.
- Le migrazioni Prompt Insights già pubblicate (`f8a9b0c1d2e3`,
  `6c7d8e9f0a1b`) non si riscrivono né si eliminano: conservare schema e dati
  preesistenti senza migrazioni distruttive o pulizia. La feature runtime resta
  esclusa; una rimozione dei dati richiederebbe una decisione separata.
- Patch, inventory, report e piani storici restano provenienza, non input da
  riapplicare. Il builder rigenera l'inventario dai commit effettivi.

## Obiettivi e limiti

**Obiettivi**

- Integrare i tag upstream mantenendone gli antenati e quelli del candidato
  GIADA nel grafo Git.
- Riconciliare le personalizzazioni una per una: `preserve`, `adapt`,
  `upstream-standard` oppure `provenance`, con ragione e test associato.
- Fermarsi dopo ciascun gate se i criteri non sono soddisfatti o se emerge una
  decisione che cambia il comportamento/dato preservato.
- Verificare audit, migrazioni, auth, MCP/retrieval, frontend e build usando
  esclusivamente fixture, mock e database temporanei isolati.
- Dopo tutti i gate e il GO automatico, rilasciare le revisioni concordate su entrambi
  i repository e pubblicare su ACR l'immagine corrispondente al build verificato.

**Non-obiettivi**

- Nessuna implementazione o operazione di build/sicurezza/release in questa
  fase di pianificazione; nessun merge/rebase/cherry-pick, installazione,
  test, push, PR, tag, release o deploy viene eseguito ora. È consentito il
  commit del solo design approvato.
- Nessun redesign dell'analytics standard upstream e nessuna nuova feature
  analytics GIADA.
- Nessuna modifica applicativa non necessaria al target upstream o a una
  personalizzazione confermata.
- Nessun collegamento a servizi, provider, credenziali o database reali; nessun
  accesso o mutamento di dati esistenti.

**Anti-obiettivi (esiti che rendono il lavoro non accettabile)**

- Perdita o riscrittura dell'ancestry pubblicata, delle revisioni Alembic o dei
  dati preesistenti; drop di tabelle Prompt Insights.
- Promozione automatica di un checkpoint successivo nonostante test falliti,
  regressioni non spiegate o audit route scoperte ma non classificate.
- Cattura nei log di segreti, body auth/chat, claim completi o contenuti cifrati.
- Completare l'integrazione assumendo che una merge pulita equivalga a
  compatibilità semantica, oppure assumendo che un rollback dell'immagine basti
  dopo una conversione dati.

**Vincoli**

- Usare solo SHA fissati e il worktree isolato; se un tag non corrisponde allo
  SHA verificato, fermarsi e aggiornare il design prima di procedere.
- Non leggere o importare modifiche non committate dal checkout primario.
- Le verifiche runtime future usano dati sintetici, mock e database temporanei;
  nessun servizio, provider, segreto o DB reale. Se un gate non è verificabile
  in questo perimetro, dichiararlo non verificato invece di allentarlo.
- Nessun avanzamento tra checkpoint prima che tutti i criteri del gate corrente
  siano soddisfatti, documentati e seguiti dal via libera esplicito dell'utente,
  registrato nel ledger con checkpoint, SHA, data e riferimento alla decisione.

## Approcci considerati

| Approccio | Pro | Contro |
| --- | --- | --- |
| **Merge progressivi per tag (scelto)** | Preserva ancestry; rende ogni release un checkpoint testabile e arrestabile; localizza regressioni e cambi schema. | Più round di integrazione e test; richiede una matrice aggiornata a ogni gate. |
| Merge diretto dal candidato a `v0.13.5` | Un solo passaggio e nessuna pausa intermedia. | Copre 1.298 commit in un unico delta; i conflitti e le regressioni sono più difficili da isolare, in particolare la conversione chat v0.13.5. |
| Replay del delta attuale o cherry-pick della storia custom | Può rendere esplicita la selezione delle modifiche custom. | Rischia di perdere ancestry o di riapplicare patch obsolete/equivalenti a upstream; il numero dei commit storici non è un inventario affidabile delle personalizzazioni attuali. |

La scelta confermata è il primo approccio. Integrare le release in ordine
upstream sul candidato GIADA isolato; non usare `ours`/`theirs` globalmente e
non trattare la pulizia del merge come criterio sufficiente.

## Architettura del lavoro e checkpoint

Creare, solo dopo approvazione del design, un worktree/branch dedicato
(nome proposto `integration-v0.13.5`) partendo dallo SHA immutabile
`9293b7b270cf891d28edc57c7062020b92628e6e`. Non usare il checkout primario
sporco né trasferirne modifiche non committate. Acquisire i tag esatti e
verificarne gli SHA prima di ogni merge. Integrare ciascun checkpoint upstream
con una merge che conservi entrambi i lati della storia; registrare il commit
finale del checkpoint dopo il suo gate. Non avanzare al successivo senza
superare il gate corrente e registrare il via libera esplicito dell'utente.

| Gate | Target e delta misurato | Scopo e condizione di stop |
| --- | --- | --- |
| 1 | `v0.12.5` — `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca` (99 commit da v0.12.4) | Primo incremento piccolo per verificare l'inventario e il metodo di riconciliazione; stop su perdita di custom, regressione auth/audit/retrieval o grafo migrazioni non intenzionale. |
| 2 | `v0.13.0` — `c38885a1a737da4968f157092f304f3b5481d0bf` (194 commit da v0.12.5) | Nuova baseline di release; ripetere l'intero gate e rivalutare API, route e contratti runtime, senza dare per scontata la validità dei test v0.12.5. |
| 3 | `v0.13.4` — `0666e59d26a4d056e0bacee41742486badd71cf8` (647 commit da v0.13.0; 358 successivi fino a v0.13.5) | Checkpoint confermato prima del gate finale: isolare il cambiamento di schema chat, i fix di sicurezza e i cambi MCP/retrieval. Fermarsi qui se il piano di migrazione non è spiegabile e verificabile con fixture. |
| 4 | `v0.13.5` — `926f826eaef6179c092a936eede6c7363e425975` (358 commit da v0.13.4) | Gate finale, con revisione specifica della conversione chat e dei requisiti di compatibilità/rollback; nessun rollout è incluso. |

Le release `v0.13.1`, `.2` e `.3` vengono incorporate nella storia quando si
avanza ai tag checkpoint successivi, ma non sono gate separati salvo che
l'ispezione del delta riveli una ragione concreta per fermarsi lì.

### Gate riutilizzabili a ogni checkpoint

Prima e dopo ciascun merge:

1. Ricalcolare il delta dai due SHA correnti e aggiornare il ledger. Verificare
   quali file custom hanno già equivalenza upstream, quali restano da adattare
   e quali nuovi contratti il target introduce. Non riusare i numeri o
   l'inventario del piano v0.12.4 come misura corrente.
2. Verificare gli antenati Git e l'identità del target; nessun marker di
   conflitto o merge irrisolto. Nessuna personalizzazione può rimanere senza
   decisione e test.
3. Eseguire i gate NIS2, auth/OAuth, MCP/retrieval, migrazioni, frontend e build
   descritti sotto, insieme ai test upstream e custom pertinenti al delta dello
   specifico checkpoint.
4. Confrontare le superfici analytics standard con il tag target e verificare
   l'assenza del runtime analytics custom.
5. Se fallisce un gate, arrestarsi su quel checkpoint. Classificare il problema
   come regressione, test/baseline upstream, differenza ambientale o decisione
   aperta; non ignorarlo sulla base di risultati storici.
6. Dopo un gate superato, attendere il via libera esplicito dell'utente per la
   tappa seguente e registrarne data, checkpoint e SHA nel ledger; l'approvazione
   del design non equivale al via libera per ogni checkpoint.

## Criteri di accettazione

### Ancestry e perimetro

- Lo SHA del candidato e ogni tag upstream integrato sono antenati del commit
  d'integrazione; ogni checkpoint registra tag SHA, merge-base e commit finale.
- Il worktree non eredita dati non committati dal checkout primario.
- Il ledger copre ogni delta corrente: funzionalità non-analytics preservate o
  adattate; personalizzazioni analytics assenti; patch/documentazione storiche
  non riprodotte come codice.
- Le superfici API/UI/metriche/traduzioni analytics corrispondono al tag
  upstream del checkpoint; endpoint custom esclusi non risultano montati.

### Audit NIS2

- Enumerare le route method/path realmente montate dal target a ogni checkpoint;
  ogni route di business ha azione semantica, actor/outcome e dati ammessi
  espliciti. Ogni esenzione tecnica è puntuale, motivata e verificata.
- Una route nuova non classificata fa fallire il gate; i fallback generici non
  valgono come classificazione business.
- Testare app e middleware configurati, successo/errore, outcome, identificatori
  sanificati e invalidazione cache; verificare esplicitamente che body e segreti
  non entrino nei log.
- Conservare la semantica audit per automazioni, apps e canali senza loggare
  chiavi, payload o ciphertext.

### Alembic e dati preesistenti

- Ricostruire il grafo Alembic dal tree target. Un solo head finale intenzionale,
  nessun parent mancante/ciclo e nessuna revisione pubblicata riscritta.
- Provare in database temporanei isolati: upgrade da DB vuoto, upgrade da
  fixture corrispondente alle revisioni GIADA pubblicate e upgrade ripetuto.
  Inserire sentinel per dati non analytics e per tabelle Prompt Insights; i
  dati restano leggibili e invariati e nessun `drop` viene eseguito.
- Per la conversione chat introdotta da v0.13.5, preparare fixture con
  cronologie rappresentative, controllare ordinamento/identità/relazioni e
  integrità dei dati; simulare interruzione e ripresa batch senza duplicazione
  o perdita. Eseguire solo su database temporanei, mai su un DB reale o su una
  copia con dati di produzione.
- Nessun test usa `DATABASE_URL`, credenziali o host di deployment reali. Se
  la verifica richiede un motore non disponibile in fixture isolata, registrare
  il gate come non verificato e fermare l'accettazione finale anziché
  dichiararlo superato.

### Auth, OAuth e controlli di accesso

- Testare MFA/OIDC/SCIM, callback e rinnovo OAuth con provider simulati e
  credenziali sintetiche; verificare autorizzazione/guard admin, revoca,
  session stamp e aggiornamento della cache solo dopo persistenza riuscita.
- Il rinnovo token MCP non espone token o claim e non dichiara successo se
  challenge o callback falliscono; il comportamento segue il contratto target.
- Nessun outbound verso provider, directory, posta o servizi reali.

### MCP e retrieval

- Testare il contratto MCP target con server/client mockati, inclusi auth,
  rinnovo/ritentativo, timeout, lifecycle e cleanup dopo esito positivo o
  errore.
- Provare proxy `trust_env`, SSL/TLS, SSRF, header e loader sync/async con
  trasporto mock o stub locale senza accesso a servizi esterni; non indebolire i
  controlli upstream.
- Verificare la diagnostica e i cambi upstream relativi a embedding/vector
  store senza collegarsi a un indice reale.

### Frontend, suite e build

- Eseguire Vitest dei comportamenti frontend preservati: connessioni salvate
  solo dopo persistenza e fallback per errori HTTP non-JSON; aggiungere test
  mirati per le UI modificate dai checkpoint.
- Eseguire `npm run check` e `npm run build` sul target, distinguendo gli errori
  baseline riprodotti dai nuovi errori introdotti. Usare solo asset e
  dipendenze già disponibili; un build che richiede download o servizi esterni
  resta esplicitamente non verificato finché non autorizzato.
- Eseguire i test backend pertinenti e, al gate finale, la suite documentata
  `pytest backend/` se fattibile nell'ambiente isolato. Riportare pass/fail/skip
  e il comando esatto per ogni gate; non usare risultati storici come prova del
  nuovo target.
- `git diff --check` pulito al termine di ogni checkpoint. Nessuna connessione
  a servizi, DB, provider o infrastruttura reali.

### Evidenze SDLC sicuro e GO automatico (GIADA)

Questo gate riguarda la futura preparazione della release GIADA. Prima di
dichiarare controlli eseguiti, il builder deve
identificare nel repository `alternasrl/giada` lo script di build effettivamente
usato e ispezionarne una revisione immutabile. L'utente conferma che lo script
specifica la destinazione ACR e i criteri CISO: estrarre da esso i valori e i
criteri effettivi, con riferimenti verificabili alla revisione e alle righe
pertinenti. Inventariare solo i controlli di sicurezza realmente presenti,
registrandone comando/config e relazione con il build; non presumere nomi,
copertura o risultati degli strumenti. Se script/revisione, destinazione ACR o
criteri CISO non sono definiti o sono ambigui, bloccare la pianificazione delle
release e del push e chiedere chiarimento.

**Evidenza statica, non esecuzione:** il coordinatore ha indicato e questa
sessione ha letto in sola consultazione i file GIADA al commit
`1c8cc951a4d82cfaf3e409a31a8f34508173386a`. `build-secure-image.sh:117-132`
usa Trivy, un ignorefile e due conteggi `jq` fail-open (`|| echo "0"`); il push
è opzionale `--push` (`:158-165`). Non invoca lo script Sonar. Il file
`scripts/monitoring/sonarcloud_security_check.sh:52-65` interroga SECURITY,
stati OPEN/CONFIRMED e impatti BLOCKER/HIGH; non verifica gli hotspot e non
prova da solo l'identità SHA. `.trivyignore:16-26` contiene commenti storici
e dichiara nessuna soppressione attiva; non contare righe commentate come CVE
ignorate. Lo script è marcato deprecato e indica `build-image.sh`: il builder
deve verificare il percorso effettivamente usato e le ref correnti prima di
eseguire alcunché.

Per dimostrare i controlli individuati, usare la skill **Audit Integrity** dopo
la loro effettiva esecuzione, verificando che ogni evidenza corrisponda al
controllo previsto, alla revisione sorgente e al build corretti; riportare
esplicitamente controlli mancanti, non eseguiti, falliti o non verificabili.
Audit Integrity non sostituisce l'esecuzione dello script e non trasforma
un'evidenza assente o parziale in un esito positivo.

#### Soglie obbligatorie prima delle release GIADA

Prima di creare la release GIADA, il candidate source/build deve superare
entrambe le soglie seguenti:

1. **SonarQube:** zero issue di security con severità `HIGH` o `CRITICAL` sui
   riferimenti sorgente immutabili che compongono le release; nella scala
   SonarCloud osservata, la mappatura adottata è SECURITY
   `impactSeverities=BLOCKER,HIGH`, stati `OPEN,CONFIRMED`. Verificare che
   l'analisi sia completata sullo stesso SHA e che siano zero anche i Security
   Hotspots non revisionati. Se mapping, ambito, paginazione o identità
   dell'analisi non sono dimostrabili, fermarsi.
2. **Trivy oppure Grype (uno scanner scelto e fissato prima dell'esecuzione):**
   zero CVE con severità `HIGH` o `CRITICAL` nell'immagine candidata immutabile
   che sarà pubblicata su ACR. Il database di vulnerabilità deve essere
   aggiornato da non più di 24 ore e la scansione deve coprire pacchetti OS e
   librerie. Il report per la soglia è completo e senza soppressioni: nessuna
   `.trivyignore` può nascondere CVE HIGH/CRITICAL al conteggio. Per qualsiasi
   voce effettivamente attiva in un ignorefile, registrare motivazione, scadenza
   e accettazione CISO; se mancanti, stop anche per report ausiliari filtrati.
   L'accettazione non deroga alla soglia zero del report non filtrato.

Prima di fidarsi del gate, correggere e testare in GIADA i conteggi fail-open:
JSON assente, malformato o schema non valido devono causare errore bloccante,
mai un conteggio zero. Il solo exit code del vecchio script non è evidenza
sufficiente. Testare separatamente il controllo Sonar/hotspot e il legame SHA;
lo script build attuale non li invoca.

Il piano esecutivo deve fissare tool/versione, configurazione, target
(revisioni sorgente o digest dell'immagine), completezza del report e criteri di
classificazione; ogni report deve riferirsi esattamente agli artefatti rilasciati.
Non si possono sostituire a posteriori target, scanner o configurazione per
ottenere un esito favorevole. Un finding HIGH/CRITICAL, una soglia non
raggiunta, esecuzione mancante, report ambiguo/incompleto/non verificabile o
strumento non disponibile significa **gate fallito: stop**; nessuna release
sorgente o push ACR è consentito. Non è previsto un percorso di deroga in questo
design: per cambiare la soglia serve una nuova decisione esplicita del
CISO/utente e una revisione/approvazione del design prima di ripianificare i
gate. Un'eventuale eccezione documentata non trasforma il gate fallito in un
gate superato.

In caso di finding che viola i gate: stop, correzione, nuovo commit, nuova
build immutabile e riesecuzione completa di **tutte** le scansioni e dei gate.
Conservare nel pacchetto anche le evidenze dei tentativi falliti; nessuna
promozione del risultato di una vecchia scansione sul nuovo commit o digest.

I criteri CISO dichiarati nello script GIADA devono essere estratti e collegati
alle evidenze, ma non possono allentare o sostituire le soglie HIGH/CRITICAL
esplicitamente fissate sopra. Se lo script le contraddice o non permette di
determinare il criterio applicabile, fermarsi e chiedere chiarimento; non
interpretare in modo permissivo.

#### Flusso di release condizionato

1. Fissare tag/versioni, relazione tra i due SHA sorgente, configurazione,
   identità e destinazione ACR ricavati dalle fonti verificate. Eseguire il
   builder senza `--push`; creare un'immagine immutabile e acquisire un
   identificatore di manifest OCI confrontabile con il digest pubblicato.
2. Eseguire tutte le scansioni sugli SHA e sull'immagine candidati; produrre un
   pacchetto pre-release con manifest hash, SHA, digest, report completi,
   verifiche Audit Integrity e prove dei tentativi falliti. Il pacchetto è
   l'input della verifica automatica GO, non il changelog.
3. Generare automaticamente il record GO solo quando tutti i gate sono superati,
   vincolandolo all'hash del manifest delle evidenze e ai relativi risultati.
   Gate mancante, fallito o ambiguo, evidenza alterata o hash non coincidente:
   nessun GO, stop. Il record non dichiara un'approvazione umana avvenuta.
4. Solo dopo il GO, registrare in un commit di changelog GIADA hash del
   pacchetto, GO e riferimenti release previsti. Il commit del changelog è
   documentale e distinto dallo SHA GIADA scansionato: la release GIADA
   punta allo SHA scansionato e la sua descrizione richiama il changelog e il
   commit documentale. Verificare che il commit documentale tocchi solo il
   changelog, sia discendente dello SHA GIADA scansionato e non venga usato
   come sorgente del build o target della release; altrimenti stop e ripianificare,
   perché usare un nuovo SHA invaliderebbe analisi, pacchetto e GO.
5. Pubblicare su ACR **senza ricostruire**, ritaggando l'identica immagine
   scansionata; verificare il digest immutabile del manifest nel registry
   rispetto all'artefatto scansionato. Se il confronto non è dimostrabile, stop.
6. Solo dopo la verifica ACR creare la release `alternasrl/open-webui`, poi la
   release `alternasrl/giada`. Prima di ogni passo verificare se l'oggetto esiste
   e che tag, SHA, digest e metadati corrispondano; se corrisponde riprendere
   dal passo successivo, altrimenti fermarsi, mai sovrascrivere. In caso di
   pubblicazione parziale mantenere evidenza dello stato e riprendere dal passo
   fallito senza rebuild né duplicati, previo controllo dei gate e GO ancora
   validi.

Nella futura voce del changelog della release GIADA, nel repository
`alternasrl/giada`, raccogliere le informazioni che consentono al CISO di
ricostruire l'SDLC sicuro e verificare il GO/NO-GO automatico:

- riferimenti immutabili ai sorgenti (commit/tag GIADA e Open WebUI), alla
  definizione/revisione dello script, alle due release sorgente e alla
  build/immagine ACR (identificatore, tag e digest immutabile);
- nome e versione effettivamente osservati per ogni controllo/tool previsto
  dallo script, comando/config rilevante, stato e risultato, con collegamento o
  identificatore immutabile alle evidenze/report della specifica esecuzione;
- risultati completi dei gate SonarQube e Trivy/Grype, target scansionati e
  conteggi HIGH/CRITICAL che attestino esplicitamente le soglie pari a zero;
- esiti distinti: superato, non superato, non eseguito/non verificato ed
  eccezione; per finding/eccezioni, descrizione, severità riportata dallo
  strumento, owner/disposizione e riferimento alla decisione che li accetta o
  li mantiene aperti;
- CVE effettivamente corrette, collegate alla fonte autorevole (advisory/CVE) e
  ai riferimenti di codice/build che attestano la correzione; non dedurre né
  inventare identificativi;
- rischi e decisioni ancora aperti e record GO automatico, con hash del manifest
  e risultati dei gate; documentare separatamente eventuali valutazioni umane.

Non inventare versioni, risultati, CVE, link, tag, digest o approvazioni. Prima
che le prove siano generate, indicare il campo come non eseguito/non disponibile.
Il GO automatico non equivale a una valutazione umana del CISO. Conservare solo
evidenze condivisibili, senza segreti o dati personali non necessari.

**Perimetro di questa fase:** la lettura delle fonti GIADA sopra è stata
soltanto statica; nessun controllo di sicurezza viene eseguito né alcun esito
dichiarato. Non modificare GIADA o altri repository, non adeguare lo script,
non avviare build o scansioni, non validare librerie e non compilare una voce di
release con risultati ipotetici. Il builder verifica ref correnti,
formato/sezione changelog, scanner e configurazioni nella fase successiva.

### Rollout e rollback (solo progettazione)

- Nessun deploy è parte di questa attività. Dopo il superamento dei gate di
  sicurezza e il GO automatico, il flusso futuro include le release in entrambi i
  repository e la pubblicazione dell'immagine su ACR; non viene eseguito in
  questa revisione.
- Prima di qualunque rollout futuro, il responsabile deve inventariare il motore
  e lo stato schema effettivi, predisporre backup verificato di DB e dati
  associati e scegliere una finestra coordinata. Le note v0.13.5 dichiarano
  incompatibilità del formato chat durante conversione: i worker/server non
  devono essere misti tra versioni incompatibili.
- Definire un criterio di stop e una procedura di recovery prima di avviare la
  migrazione. Se restore del backup è necessario, un rollback della sola
  immagine non basta. Non eseguire qui migration, deploy, switch di traffico o
  restore.

## Cosa resta al builder

- Ricalcolare a ogni tag l'inventario esatto del delta e decidere per ogni
  percorso `preserve`, `adapt`, `upstream-standard` o `provenance`, distinguendo
  i casi file-per-file e le feature upstream già equivalenti.
- Ispezionare i codici di migrazione effettivi fino a v0.13.5 e progettare
  fixture che provino la conversione chat ripetibile/resumable sui soli motori
  isolati disponibili. La nota di release non sostituisce la verifica del
  codice.
- Rivalutare catalogo NIS2 e test alla luce delle route e dei middleware di ogni
  target; non presumere validi i conteggi v0.12.4.
- Adeguare i selettori test, dipendenze e diagnostiche ai manifest del tag
  target, separando problemi preesistenti e regressioni.
- Nel repository GIADA, identificare e ispezionare il vero script di build e
  il changelog/template release prima di specificare i controlli eseguibili e
  la forma della loro evidenza; non assumere il contenuto dello script. Lo
  script è la fonte autorevole per destinazione ACR e criteri CISO dichiarati:
  estrarre e citare i valori effettivi. Se mancano o sono ambigui/discordanti
  con le soglie confermate, bloccare e chiedere chiarimento prima di release o
  push.
- Fissare prima delle scansioni le versioni/configurazioni dei tool, il target
  di SonarQube e il digest/target immagine di Trivy o Grype. Scegliere uno tra
  Trivy e Grype; nome/tag immagine, identità/credenziali di pubblicazione e
  relazioni di versione/release devono essere ricavati dalle fonti autorevoli e
  confermati nel piano, senza inventarli.
- Preparare, senza eseguirlo, un piano operativo di rollout/rollback per il
  deployment reale. Motore effettivo, inventario dati, finestra, destinazione
  del deploy e autorizzazione al deploy restano decisioni operative future,
  non assunzioni di questo design.
- La soglia zero HIGH/CRITICAL è fissata; il GO automatico non deroga alle
  soglie né attribuisce al CISO una valutazione umana non avvenuta.

## Riferimenti storici

- `docs/reconciliation/2026-10-28-reconcile-v0.12.4.md` — risultato e limiti
  del candidato GIADA v0.12.4.
- `docs/superpowers/plans/2026-10-27-reconcile-v0.12.4.md` —
  gate e aree di test precedenti, da riutilizzare solo dove ancora pertinenti.
- `docs/superpowers/specs/2026-10-12-reconcile-v0.12.0-design.md` —
  razionale sul merge ancestry-preserving e rifiuto di replay/cherry-pick
  indiscriminati.
- `patches/integration-v0.12.4-decisions.md` — ledger per le personalizzazioni
  attuali e decisioni analytics/migrazioni già documentate.
