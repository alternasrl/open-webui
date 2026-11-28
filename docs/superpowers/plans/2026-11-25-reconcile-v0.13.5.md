# Riconciliazione GIADA v0.13.5 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Integrare progressivamente upstream v0.13.5 preservando GIADA non-analytics e, dopo tutti i gate e il GO automatico, pubblicare le due release e l'immagine scansionata.

**Architecture:** Merge ancestry-preserving a checkpoint in un worktree isolato; dopo ogni gate fermarsi e ottenere il via libera esplicito dell'utente. La release usa un pacchetto di evidenze immutabile e un GO automatico vincolato al suo hash; il commit di changelog successivo è solo documentale, non la revisione rilasciata.

**Tech Stack:** Git, FastAPI/Python/pytest, SQLAlchemy/Alembic, SvelteKit/Vitest, Docker/OCI, SonarCloud/SonarQube, Trivy o Grype, Audit Integrity, Azure Container Registry.

**Spec:** `docs/superpowers/specs/2026-11-25-reconcile-v0.13.5-design.md`, approvata il 2026-11-25.

## Global Constraints

- Questo documento è solo un piano: non eseguire merge, build, scan, test, modifiche GIADA, release, push o deploy durante la sua redazione.
- Base GIADA Open WebUI `9293b7b270cf891d28edc57c7062020b92628e6e`; design approvato `f797423fb35f51c29b115ca61eafc881dc5f71dd`.
- Checkpoint obbligatori, in ordine: `v0.12.5` `f7ac7ee10962ddec0017f5c29b6740d9b9c5faca`; `v0.13.0` `c38885a1a737da4968f157092f304f3b5481d0bf`; `v0.13.4` `0666e59d26a4d056e0bacee41742486badd71cf8`; `v0.13.5` `926f826eaef6179c092a936eede6c7363e425975`.
- Ogni checkpoint supera tutti i gate, poi richiede un via libera esplicito dell'utente, registrato con SHA e data, prima della tappa successiva.
- Mantenere analytics standard upstream; non riportare runtime Prompt Insights/routing analytics. Mantenere revisioni pubblicate, parent e dati Prompt Insights senza drop.
- Test applicativi con fixture e database temporanei isolati; mai servizi o dati reali. Analisi Sonar e registry sono operazioni di release distinte, da eseguire solo nella fase prevista dopo approvazione del piano; mai usare dati reali nei test.
- Prima della pubblicazione: zero issue Sonar security HIGH/CRITICAL (mapping verificato BLOCKER/HIGH), zero hotspot non revisionati, zero CVE HIGH/CRITICAL in report completo non filtrato Trivy o Grype, DB CVE ≤24h, copertura OS e librerie. Qualsiasi errore, dato ambiguo o mancante è stop.
- Decisione utente 2026-11-25: GO automatico solo dopo tutti i gate superati, registrato con risultati e hash del manifest delle evidenze. Non attribuire approvazione umana; non cambiare SHA o digest dopo scansioni e GO.
- Release/push condizionati al superamento di tutti i gate e al GO automatico: prima push ACR, verifica digest, release `alternasrl/open-webui`, release `alternasrl/giada`. Nessun deploy.
- Ogni commit esecutivo AI-assisted include `Co-authored-by: Copilot App <223556219+Copilot@users.noreply.github.com>`; non includere segreti nei log o nelle evidenze.

## Review Focus

1. **Report JSON assente, troncato o schema errato:** il gate Trivy deve fallire, non contare zero. Test in Task 5.
2. **Analisi Sonar vecchia o incompleta:** risultato su SHA diverso, hotspot non revisionati, paginazione/errore API devono fermare la release. Test in Task 5.
3. **CVE nascoste da ignorefile:** un finding HIGH/CRITICAL non filtrato blocca anche con eccezione CISO; test in Task 5.
4. **DB preesistente/chat interrotta:** sentinel Prompt Insights e storia chat sopravvivono a upgrade e ripresa senza duplicati. Test in Task 3.
5. **GO o pubblicazione parziale:** hash errato, GO mancante, digest differente o tag esistente incompatibile bloccano senza rebuild/sovrascrittura. Prove simulate in Task 6 e 7.

## Mappa dei file e artefatti

- Open WebUI: `backend/open_webui/main.py`, `middleware/access_log.py`, `middleware/audit_routes.py`, `utils/audit.py`, `utils/oauth.py`, `utils/automations.py`, `utils/mcp/client.py`, `retrieval/**`, `routers/audio/**` e test corrispondenti: adattamenti mirati solo dove il delta del checkpoint li richiede.
- Open WebUI: `backend/open_webui/migrations/versions/**` e `test/models/test_migration_v0124_reconciliation.py`: grafo e fixture di upgrade; nuove revisioni di merge solo se necessarie, mai modifica delle pubblicate.
- Open WebUI: `src/lib/components/admin/Settings/Connections*.svelte`, `connections-save.ts`, `src/lib/apis/openai/index.ts` e relativi test: contratti frontend esistenti.
- Open WebUI: `patches/integration-v0.13.5-decisions.md` (nuovo): ledger per checkpoint, ref, decisioni per delta, prove, limiti e via libera.
- GIADA, solo dopo inizio autorizzato dell'esecuzione: `build-secure-image.sh`, `scripts/monitoring/sonarcloud_security_check.sh`, `.trivyignore`, test di shell e changelog/template release individuati sul commit corrente. Verificare anche `build-image.sh` indicato come sostituto dello script deprecato; se la entrypoint reale differisce, adattare il task al percorso effettivo e bloccare su ambiguità.
- Pacchetto di evidenze: directory protetta esterna ai tree di build, con manifest SHA-256, report completi, stato tentativi e GO separato. Nessuna credenziale o dato reale nei report esportati.

---

### Task 1: Congelare riferimenti e inventario

**Files:** Create `patches/integration-v0.13.5-decisions.md`; consultare `patches/integration-v0.12.4-decisions.md` e il report `docs/reconciliation/2026-10-28-reconcile-v0.12.4.md`.

**Interfaces:** Consumes SHA fissati e design; produces ledger con `checkpoint`, SHA fork/target/base/merge, decisione per percorso o comportamento, test ed esito, autorizzazione al passaggio.

- [ ] Verificare che il commit approvato sia discendente del candidato `9293b7b2…`; iniziare un worktree isolato tramite `superpowers:using-git-worktrees`, mai dal checkout principale sporco.
- [ ] Acquisire i tag upstream e confrontare ciascun commit con gli SHA nei Global Constraints; se ref o base non coincidono, stop e chiedere una nuova decisione.
- [ ] Calcolare il delta `33c1978d…` → `9293b7b2…`, poi confronti e merge-base della prima tappa; classificare ogni delta non analytics `preserve`, `adapt`, `upstream-standard`, `provenance`, con test e proprietario. Usare i documenti storici solo come riferimento.
- [ ] Registrare nello stesso ledger le impostazioni di isolamento (DB sintetico, rete esterna disabilitata nei test applicativi), comandi e SHA. Non acquisire dati non committati o archivi di patch come input runtime.
- [ ] Controllo: inventario completo, checkpoint e SHA corretti; `rtk git diff --check` pulito. Commit del ledger se non vi è un merge pendente.

### Task 2: Primo checkpoint v0.12.5

**Files:** ledger Task 1; runtime e test elencati nella mappa, solo dove necessario; nuove revisioni Alembic se richieste.

**Interfaces:** Consumes candidato e inventario Task 1; produces commit di integrazione con candidato e `f7ac7ee…` antenati, ledger e prove gate.

- [ ] Prima del merge acquisire delta, overlap e grafo; preservare i due lati con merge Git a tre vie, senza sostituire globalmente `ours` o `theirs`.
- [ ] Per ogni conflitto e automerge che tocca custom, mantenere/adattare la parte non analytics secondo il ledger, adottando il contratto target; registrare equivalenze upstream dimostrate.
- [ ] Applicare i gate ripetibili di Task 3 al target v0.12.5, inclusi test di regressione per nuovi comportamenti e route.
- [ ] Verificare che il candidato e il target siano antenati del commit di checkpoint con `rtk git merge-base --is-ancestor`, senza marker o conflitti residui.
- [ ] Registrare SHA, comandi/esiti/skip e inventario nel ledger. Se un gate non è verificabile, stop; dopo successo attendere e registrare il via libera esplicito dell'utente prima di Task 4.

### Task 3: Gate ripetibili per ogni checkpoint

**Files:** `backend/open_webui/test/middleware/test_access_log_route_coverage.py`, `test_access_log_runtime.py`, `test_access_log.py`; `test/models/test_migration_v0124_reconciliation.py`; `test/routers/test_v0120_mfa_oauth.py`, `test_v0114_admin_guards.py`, `test_v0120_audio_validation.py`, `test_v0124_analytics_surface.py`; `test/utils/test_automations_audit.py`, `test_mcp_v0120.py`; `test/retrieval/test_web_loader_safety.py`; `src/lib/components/admin/Settings/Connections.save.test.ts`, `src/lib/apis/openai/index.test.ts`. Adattare selettori ai percorsi effettivi del target, registrando eventuali rinomine.

**Interfaces:** Consumes checkpoint corrente e ledger; produces evidenza pass/fail per NIS2, migrazione, analytics, backend, frontend e build sullo stesso SHA.

- [ ] **NIS2:** aggiungere prima le asserzioni di regressione per ogni nuova route montata: route business ignota fallisce la guardia; eventi success/failure hanno action, actor/outcome e ID sanificati; log non contengono token, query, body auth/chat o ciphertext. Eseguire i test di `backend/open_webui/test/middleware/` e `test/utils/test_automations_audit.py` nell'ambiente isolato. Atteso: zero route business non classificate, zero nuove esclusioni generiche, test verdi.
- [ ] **Migrazioni:** aggiungere prove di DB vuoto, upgrade da fixture `3a9d5e7c1b42`, upgrade ripetuto e sentinel auth/chat/Prompt Insights invariati; grafi senza parent mancanti/cicli e singola head intenzionale. Se emergono head divergenti, aggiungere una nuova merge revision, senza cambiare revisioni pubblicate. Eseguire i test migrazione pertinenti; registrare engine/skip.
- [ ] **v0.13.5 in particolare:** fixture chat con più messaggi, ordering, ID e relazioni; interrompere durante batch, riprendere due volte e asserire nessuna perdita/duplicato. Eseguire solo su DB temporaneo, non su copie di produzione. Se engine richiesto non è riproducibile isolatamente, gate non verificato e stop.
- [ ] **Auth e provider:** testare MFA/OIDC/SCIM, guard admin, cache dopo persistenza riuscita/fallita, revoche e rinnovo OAuth MCP con provider mock; eseguire test auth, admin e automazioni elencati sopra.
- [ ] **MCP/retrieval/audio:** testare timeout, rinnovo/failure e cleanup MCP, `trust_env` true/false, SSRF, TLS e chiusura probe anche su errore, validazione path audio; eseguire i test MCP/retrieval/audio elencati sopra senza outbound.
- [ ] **Analytics:** confrontare router, API e UI analytics-only con il tag corrente; verificare endpoint custom non montati e dati legacy conservati; nei file misti verificare solo i delta non analytics.
- [ ] **Frontend:** `rtk npm run test:frontend -- --run src/lib/components/admin/Settings/Connections.save.test.ts src/lib/apis/openai/index.test.ts`; atteso raccolta effettiva dei due file e successo. Aggiungere i test mirati necessari se le interfacce cambiano.
- [ ] **Suite/build:** eseguire `rtk proxy python -m pytest -q backend/`, `rtk npm run check`, `rtk npm run crypto:verify`, `rtk npm run build` in isolamento ove fattibili. Riprodurre eventuali errori di baseline sul medesimo tag upstream; un build/test non eseguito o skip sostanziale resta non verificato e blocca il gate. Non usare test vuoti come prova.
- [ ] **Prova per ogni modifica:** scrivere test che fallisca sul comportamento errato, osservarne il fallimento, applicare la modifica minima, ripeterlo fino al successo; registrare comando e risultato nel ledger. Mai committare parzialmente un merge pendente.

### Task 4: Checkpoint v0.13.0, v0.13.4 e v0.13.5

**Files:** quelli del Task 2 e Task 3; ledger Task 1.

**Interfaces:** Consumes checkpoint precedente approvato e rispettivo SHA target; produces tre checkpoint indipendenti, ciascuno con commit, inventario, risultati e via libera registrato.

- [ ] Per `v0.13.0` `c38885a1…`: ricalcolare delta dal checkpoint v0.12.5; eseguire Task 2 per il tag e tutti i gate Task 3. Stop e attendere via libera esplicito prima di v0.13.4.
- [ ] Per `v0.13.4` `0666e59d…`: ricalcolare delta, ripetere merge ancestry-preserving e gate Task 3; stop e attendere via libera esplicito prima di v0.13.5.
- [ ] Per `v0.13.5` `926f826e…`: ripetere merge e gate, con la prova di interruzione/ripresa della conversione chat di Task 3. Verificare che candidato e tutti e quattro i tag siano antenati del commit finale.
- [ ] Registrare per ogni checkpoint SHA, cambi, route, migrazioni, pass/fail/skip e motivo delle decisioni; nessun gate si considera superato per inferenza dal checkpoint precedente. Dopo il gate finale richiedere il via libera esplicito prima dei task GIADA/release.

### Task 5: Rendere verificabili i gate di sicurezza GIADA

**Files:** GIADA `build-secure-image.sh:117-151`, `scripts/monitoring/sonarcloud_security_check.sh:52-89`, `.trivyignore`; identificare `build-image.sh` e test esistenti prima di modificarli.

**Interfaces:** Consumes script GIADA e ref verificati; produces guardie fail-closed con report completi legati a SHA/digest e test mockati, più inventario delle impostazioni ACR/CISO.

- [ ] In worktree GIADA isolato leggere script reali e changelog a commit fissato; citare righe per destinazione ACR, policy CISO, build entrypoint, controlli e identità. Se una configurazione manca, è ambigua o confligge con i requisiti della spec, stop e chiedere chiarimento.
- [ ] Aggiungere test con comandi `docker`, `trivy`, `jq`, `az` mockati: JSON valido vuoto => pass; HIGH/CRITICAL => fail; JSON assente/malformato/schema errato, `jq`/Trivy in errore => fail; build senza `--push` => nessuna chiamata a `az`/push. Verificare prima che i casi di parse falliscano sullo script storico.
- [ ] Rimuovere entrambi i fallback `|| echo "0"` dallo script reale; controllare validità e schema del report prima di contare e propagare errore non zero. Rieseguire i test mockati: tutti passano e nessun input malformato produce zero.
- [ ] Definire e testare controllo SECURITY `OPEN,CONFIRMED`, `impactSeverities=BLOCKER,HIGH`, zero hotspot non revisionati e analisi completata sullo SHA sorgente. Mockare anche risultati paginati, API guasta, SHA diverso e analysis pending: tutti bloccano. L'attuale query SonarCloud separata non soddisfa da sola hotspot/legame SHA.
- [ ] Per il report soglia usare scansione senza ignorefile e provare che una CVE HIGH presente nel report completo blocchi anche se ignorata nel report ausiliario. Per ogni voce attiva dell'ignorefile registrare motivazione, scadenza e accettazione CISO; mancanza di uno blocca. Il commit `1c8cc951…` dichiara nessuna soppressione attiva: verificare nuovamente senza contare i commenti.
- [ ] Fissare prima del run effettivo scanner Trivy o Grype, versione/config, data e versione DB, OS+library coverage, SHA e digest; DB oltre 24h o target/report incompleto => stop. Eseguire solo test mock in questo task; il run reale appartiene a Task 6.
- [ ] Verificare i test e `git diff --check`, registrare i cambi e creare commit GIADA con trailer richiesto; non eseguire push o release.

### Task 6: Build isolata, evidenze e GO automatico

**Files:** script e test GIADA verificati Task 5; pacchetto esterno ai tree di build; changelog GIADA identificato Task 5.

**Interfaces:** Consumes checkpoint finale approvato, commit GIADA con guardie, config fissata e build entrypoint; produces immagine scansionata, pacchetto SHA-256 immutabile e GO automatico vincolato al suo hash.

- [ ] Verificare che source SHA dei due repo, versione/relazione release, configurazioni e tag siano fissati. Usare `build-secure-image.sh` senza `--push` se confermato entrypoint; nessun push in build. Registrare immagine e digest manifest OCI in forma confrontabile con il registry; non confondere Docker image ID e manifest digest.
- [ ] Eseguire la scansione Sonar completa sullo SHA candidato e la scansione Trivy o Grype non filtrata sull'immagine esatta, più tutti i controlli previsti dallo script; fissare versione DB aggiornata ≤24h e copertura OS+librerie. Raccogliere report interi, exit code e identità target.
- [ ] Se qualunque gate fallisce, conservare le prove del tentativo, fermarsi, correggere e produrre un nuovo commit e una nuova build; ripetere **tutte** le scansioni per il nuovo SHA/digest. Non cancellare i tentativi falliti.
- [ ] Applicare Audit Integrity alle evidenze: mappare ogni controllo reale al report e target, verificare completezza/schema, conteggi, tool/versioni, CVE e assenza di segreti. Creare manifest SHA-256 con hash di ogni evidenza, SHA sorgente e digest; includere le prove dei tentativi falliti e conservare l'hash del manifest.
- [ ] Generare il record GO automaticamente solo dopo tutti i gate superati, legandolo ai risultati e all'hash del manifest immutabile. Testare con fixture che gate mancante/fallito/ambiguo, hash diverso o evidenza alterata => stop; non attribuire approvazione umana.
- [ ] Dopo il GO creare commit GIADA limitato al changelog che registri hash/GO e riferimenti release previsti. Verificare con `git diff --name-only` tra SHA scansionato e commit changelog che il solo file cambiato sia il changelog e che sia discendente. Lo SHA scansionato rimane il target release e build; il changelog documentale è richiamato dalla descrizione release. Se il processo GIADA richiede che il tag sorgente punti al commit di changelog post-GO, stop: ciò invaliderebbe l'identità di scansione e richiede una nuova decisione.

### Task 7: Pubblicazione idempotente e handoff

**Files:** evidenze Task 6; changelog GIADA; release `alternasrl/open-webui` e `alternasrl/giada`; ACR individuato in Task 5.

**Interfaces:** Consumes GO valido e manifest Task 6; produces digest ACR verificato e due release ordinate con riferimenti immutabili, senza deploy.

- [ ] Con fixture/mock, provare la sequenza: oggetto assente => creazione; oggetto esistente con SHA/digest e metadati corrispondenti => ripresa; oggetto divergente o verifica digest non disponibile => stop senza sovrascrittura. Provare fallimento dopo ciascuna pubblicazione e ripresa senza rebuild.
- [ ] Prima di agire verificare GO, integrità manifest, SHA e digest e gate attuali. Taggare **l'immagine scansionata**, non ricostruire; fare push al repository ACR verificato, confrontare digest OCI nel registry con quello scansionato. Se non corrisponde o non è confrontabile, stop.
- [ ] Controllare se la release Open WebUI esiste: se assente crearla al commit scansionato, seguendo la convenzione tag del repo; se esistente con identità diversa, stop. Riportare tag, SHA, link e digest ACR nelle evidenze.
- [ ] Solo dopo la release Open WebUI verificata, creare/verificare la release GIADA al commit scansionato, collegando commit di changelog post-GO, hash manifest, GO e release Open WebUI. Stessa regola stop per oggetto esistente divergente.
- [ ] In caso di successo o pubblicazione parziale riportare stato di ciascun passo e riferimenti verificati. Il changelog include risultati e tool/versioni, CVE effettivamente corrette con advisory, eccezioni/limiti e record GO automatico con hash manifest; non inventare valori. Nessun deploy o modifica DB reale.

## Autorevisione del piano

- I quattro checkpoint e i gate ripetibili sono coperti dai Task 1–4, con via libera utente tra tappe.
- Le superfici analytics standard, la preservazione delle migrazioni pubblicate e i dati Prompt Insights hanno verifiche esplicite; conversione chat e rollback sono vincoli della spec.
- I Task 5–7 coprono fail-closed, report non filtrati, SHA/digest, GO non circolare, ordine e ripresa idempotente. Il tag GIADA resta sul commit scansionato; se il processo richiede diversamente è necessario fermarsi.
- Le decisioni dipendenti dal repository GIADA (entrypoint corrente, scanner, versione, criteri CISO, release/tag/ACR) non vengono inventate: la loro estrazione verificabile è precondizione e un'incompatibilità è uno stop.
