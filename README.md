# NetVar repeater

Program dla Windows 10/11 (x64), który **kopiuje odebrane datagramy UDP** z wybranego portu odbiorczego i **wysyła ich zawartość** pod inny adres IP i port (także broadcast). Działa jako usługa startująca z systemem; ikona w zasobniku (systray) służy do podglądu statystyk i sterowania.

## Pliki projektu (wszystkie w jednym katalogu)

| Plik | Rola |
|---|---|
| `service.cpp` | Usługa Windows: przechwytywanie (WinDivert), przekazywanie, liczniki, log, nadzór, serwer named pipe; tryb konsolowy `--console` |
| `tray.cpp` | Ikona w zasobniku: okienko przy najechaniu, okno statusu, menu, edytor konfiguracji |
| `common.h` | Protokół usługa ↔ tray, ścieżki plików |
| `config.h` | Parsery `config.txt` (reguły) i `settings.ini` (karty, log, limit pps) |
| `adapters.h` | Wspólna enumeracja kart sieciowych (usługa i okno konfiguracji) |
| `NetVarRepeater.cbp` | Projekt Code::Blocks (targety `Service`, `Tray`) – wyniki i pliki `.o` trafiają do tego samego katalogu |
| `install.bat` / `uninstall.bat` | Instalacja / usunięcie usługi i autostartu ikony |
| `README.md` | Ta dokumentacja |

Po kompilacji w tym samym katalogu powstają `NetVarRepeaterService.exe` i `NetVarRepeaterTray.exe`; dokładasz do niego `WinDivert.dll` i `WinDivert64.sys`.

## Funkcje

- Reguły UDP: `ip_nadawcy + port odbiorczy → ip docelowy + port docelowy [id:LISTA]`, do 256 reguł. **Każda reguła działa niezależnie od pozostałych**: reguły mogą się nakładać, a jeden pakiet może być przekazany przez kilka reguł (każda ma własne liczniki).
- **Filtr ID NetVar w regule** (opcjonalne piąte pole): `id:7`, zakres `id:100-110`, lista `id:7+100-110`. Reguła z `id:` przekazuje tylko poprawne telegramy NetVar (CODESYS/WAGO) o wskazanych ID listy z danego nadawcy; reguła bez `id:` przekazuje wszystkie pakiety, jak dotychczas.
- **Monitor ID NetVar** (opcja *Loguj ID NetVar* w ustawieniach): wykrywa, kto (adres IP) wysyła jakie ID list zmiennych, i zapisuje to do pliku `netvar_ids.csv` oraz pokazuje w tabeli *Wykryte ID NetVar* w oknie statusu. Działa niezależnie od reguł i obejmuje wszystkie pakiety NetVar na skonfigurowanych portach – także te, których żadna reguła nie przekazuje (w pliku jest informacja, czy i przez jaką regułę dany pakiet jest używany). Szczegóły w sekcji *Monitor ID NetVar*.
- `ip_nadawcy = 0.0.0.0` = **dowolny nadawca** (także broadcast). Cel może być broadcastem ograniczonym (`255.255.255.255`) lub kierowanym (np. `192.168.1.255`).
- **Port nie jest blokowany**: WinDivert w trybie `SNIFF` (kopia pakietu), brak `bind()` na porcie odbiorczym.
- Automatyczny start z systemem; **ponawianie startu po błędzie** (WinDivert niezaładowany, brak reguł, brak sieci...) z narastającym odstępem 5 → 10 → 20 → 30 → 60 s. Nie dotyczy stanu „zatrzymany przez użytkownika”. Usługa restartuje się też po awarii procesu (ustawienia SCM).
- **Wybór kart sieciowych w oknie konfiguracji** (zakładka *Karty sieciowe*): tabela wszystkich kart z polami ☑/☐ **Odbiór** i **Wysyłanie** osobno dla każdej karty. Karta bez zapisanego wyboru (np. nowa) dostaje wartość domyślną: **fizyczna = włączona, wirtualna = wyłączona** (VMware, VirtualBox, Hyper-V/vEthernet, WSL, Docker, VPN/TAP/WireGuard, Bluetooth PAN, tunele – rozpoznanie po typie interfejsu, prefiksie MAC i nazwie/opisie). Wybór użytkownika zawsze ma pierwszeństwo nad heurystyką. Karty zapisane, ale chwilowo odłączone, pozostają na liście (stan „nieobecna”) i można je ustawić z góry. Karta jest identyfikowana po GUID, a nie po zmiennym indeksie.
- Jeśli trasa do celu prowadzi przez kartę z **wyłączonym wysyłaniem**, pakiet jest odrzucany i liczony jako błąd z czytelnym komunikatem (zamiast cichego wycieku przez wyłączoną kartę). Przy braku trasy (błąd `GetBestInterfaceEx`) o wyjściu decyduje system.
- **Log** `C:\ProgramData\NetVarRepeater\netvarrepeater.log` z rotacją: limit w **MB (liczba całkowita ≥ 1, domyślnie 1)** ustawiasz w oknie konfiguracji (zakładka *Ustawienia*). Po przekroczeniu limitu plik jest przenoszony do `.log.1` (nadpisując poprzedni), więc zajęcie dysku to najwyżej ok. 2 × limit. Log otworzysz z menu ikony (*Otwórz log*, *Otwórz folder logu*) lub przyciskiem w zakładce *Ustawienia*. Zapisywane są: start/stop, konfiguracja i odrzucone linie, lista kart i wybrane wyjścia, błędy WinDivert i wysyłki (ograniczone do 1 wpisu/min na regułę), ostrzeżenia o limicie pakietów.
- **Ochrona przed pętlą**: (1) odrzucanie pakietów, których nadawcą jest własny adres, (2) filtr `loopback == 0` i tylko ruch przychodzący, (3) brak odsyłania broadcastu na kartę odbiorczą, (4) pominięcie broadcastu kierowanego na tę samą sieć i ten sam port (ping-pong z drugim repeaterem), (5) limit pakietów/s na regułę (zakładka *Ustawienia*, domyślnie 2000, `0` = bez limitu).
- **Tryb konsolowy**: `NetVarRepeaterService.exe --console` – ten sam kod w oknie konsoli, log na ekranie, Ctrl+C kończy. Wymaga administratora; odmawia startu, gdy zainstalowana usługa już działa. Target `Service` w Code::Blocks ma ten parametr ustawiony.

### Ikona, okienka i menu

- Ikona ma napis „NV” (na 16×16 pełna nazwa się nie mieści), pełne „NetVar repeater” jest w tooltipie i tytułach okien. Kolor: **szary** – usługa niedostępna lub przekazywanie nie działa (zatrzymane / błąd startu), **zielony** – przekazywanie działa. Błędy wysyłania nie zmieniają koloru – widać je w okienku przy najechaniu i w oknie statusu.
- **Najechanie**: zwarte okienko – stan, start, czas pracy, błędy, liczniki ogólne i po dwie linie na regułę (liczniki + karta odbiorcza → karty wysyłające z adresami IP).
- **Kliknięcie ikony**: okno statusu (tabela wszystkich reguł: odebrane, przekazane, błędy, pominięte, dane odebrane/wysłane, karta odbiorcza i wysyłająca z IP i indeksem) z przyciskami Start/Stop/Reset/Edytuj. Odświeża się co 2 s bez migotania.
- **Prawy przycisk**: status, lista reguł (kliknięcie otwiera edytor), `Edytuj konfigurację (reguły, karty, ustawienia)...`, `Otwórz log`, `Otwórz folder logu`, **Start** (wczytuje konfigurację), **Stop**, **Reset** (wczytuje konfigurację i zeruje liczniki; stan Start/Stop bez zmian), `Zamknij ikonę`.
- Polecenia wykonują się w tle – okna się nie blokują, a status jest dostępny także podczas Start/Reset (usługa obsługuje pipe w 3 wątkach). Chwilowe braki odpowiedzi nie zmieniają ikony na szarą (dopiero 3 kolejne).
- **Okno konfiguracji** (trzy zakładki):
  - *Reguły* – edytor tekstu: Ctrl+A, Ctrl+S, Esc, Ctrl+Tab (do przycisków), bieżąca walidacja (liczba reguł i błędów, wiersz/kolumna), przycisk *Następny błąd*,
  - *Karty sieciowe* – tabela kart (nazwa, adres IPv4, stan, typ, GUID) z polami Odbiór / Wysyłanie; klik w ☑/☐, klawisze Spacja/R (odbiór) i W (wysyłanie) albo przyciski; *Domyślne (fizyczne)* przywraca wartości z heurystyki, *Odśwież listę* wczytuje karty ponownie,
  - *Ustawienia* – maksymalny rozmiar logu w MB, limit pakietów/s, przycisk *Otwórz log*.
  *Zapisz* zapisuje `config.txt` i `settings.ini` (po walidacji; ostrzega, gdy żadna karta nie ma odbioru lub wysyłania), *Zapisz i zastosuj* dodatkowo wysyła Start. Przy zamykaniu pyta o niezapisane zmiany.
- **Ikona nie ma trafiać do ukrytych**: Windows 11 domyślnie chowa nowe ikony. Tray ustawia w `HKCU\Control Panel\NotifyIconSettings\<id>` wartość `IsPromoted = 1` dla własnego pliku exe (kilka prób po starcie, bo wpis tworzy Explorer). To mechanizm nieudokumentowany przez Microsoft – na Windows 10 klucz nie istnieje i ikona jest widoczna, jeśli użytkownik jej sam nie ukryje. Jeśli ręcznie przeniesiesz ikonę do ukrytych, przy następnym starcie tray zostanie przypięta ponownie.

## Konfiguracja

**Reguły** – `C:\ProgramData\NetVarRepeater\config.txt` (tworzony z komentowanym przykładem przy pierwszym starcie, UTF-8):

```
# ip_nadawcy  port_odbiorczy  ip_docelowy  port_docelowy
0.0.0.0    1202  192.168.1.10     1203
10.0.0.1   1203  192.170.10.3     1203
0.0.0.0    1202  192.170.10.4     1202
10.0.0.1   1203  255.255.255.255  1203
10.0.0.40  1202  192.168.1.10     1202  id:7+100-110     # tylko ID 7 oraz 100..110 z tego nadawcy
```

- Separatory: spacje, tabulatory lub przecinki. Komentarze: `#` lub `;`. Piąte pole `id:` jest opcjonalne; przecinek jest separatorem pól, więc `id:1+2, 3` oznacza ID 1, 2 i 3. Zakresy `A-B` (A ≤ B), ID 0–65535.
- Błędne linie (zły adres/port, brak 4 pól, zły zapis `id:`, duplikat – ta sama reguła wraz z ID) są pomijane i widoczne w statusie, edytorze i logu.
- Brak poprawnych reguł = usługa nie przekazuje i ponawia próbę (można poprawić plik bez klikania Start). **Wyjątek:** gdy włączony jest monitor ID NetVar, usługa pracuje także bez reguł – jako sam monitor (przydatne do odkrycia nadawców i ID przed napisaniem reguł).
- Dawne ustawienia `exclude_virtual`, `max_pps`, `log_max_kb` **nie są już czytane z `config.txt`** – linia z takim kluczem jest zgłaszana jako błąd z prośbą o usunięcie; ustawienia są teraz w oknie konfiguracji.

**Ustawienia** – `C:\ProgramData\NetVarRepeater\settings.ini`, zarządzany przez okno konfiguracji (nie trzeba go edytować ręcznie):

```
log_max_mb = 1
max_pps = 2000
netvar_log = 0                         # 1 = monitor ID NetVar włączony
netvar_interval_s = 5                  # co ile sekund aktualizować CSV (1..3600)
netvar_ports = 1202                    # porty nasłuchu monitora (po przecinku)
netvar_max_entries = 1024              # limit wpisów monitora (16..10000)
adapter = {GUID}|odbior|wysylanie|nazwa      # po jednej linii na kartę, 1 = włączone, 0 = wyłączone
```

Brak pliku = ustawienia domyślne (log 1 MB, 2000 pakietów/s, monitor NetVar wyłączony, interwał 5 s, port 1202, karty fizyczne włączone, wirtualne wyłączone). Zmiany działają po **Start** lub **Reset**.

## Monitor ID NetVar

Włączasz go w oknie konfiguracji (zakładka *Ustawienia*): pole wyboru **Loguj ID NetVar**, interwał zapisu CSV w sekundach (domyślnie **5**), **porty nasłuchu monitora** (domyślnie 1202; dowolna lista, niezależnie od portów w regułach – porty monitora są dodawane do filtru WinDivert) oraz **maksymalna liczba wpisów** (domyślnie 1024, zakres 16–10000). Ustawienia obowiązują po **Start / Reset**.

**Co jest analizowane.** Nagłówek telegramu NetVar (20 B, little-endian): sygnatura `00 2D 53 33`, typ wiadomości (offset 4), ID listy / Index (8), SubIndex (10), Items (12), Length (14), Counter (16), Flags (18), Checksum (19). Pakiety z właściwą sygnaturą są klasyfikowane jako: **dane zmiennych** (typ 0 i pole Length równe długości datagramu), **inne typy** (typ ≠ 0: odczyt/zapis parametrów SDO, potwierdzenia, prośby bootup, kody błędów – **też są logowane**, z numerem i nazwą typu, np. `5 - ODAcknowledgement`, `6 - ODBootUpRequest`) oraz **zła długość** (typ 0, ale Length ≠ długość datagramu – tylko zliczane). Pakiety bez sygnatury są tylko zliczane. Nadawca = adres IP pakietu (nie port źródłowy). Monitor widzi tylko pakiety z kart z włączonym **odbiorem** (zakładka *Karty sieciowe*).

**Plik `netvar_ids.csv`** (`C:\ProgramData\NetVarRepeater\`) jest **jednym plikiem, uaktualnianym w miarę wykrywania nowych ramek** – cały plik jest zapisywany od nowa (atomowo), nie częściej niż co ustawiony interwał i tylko gdy pojawiły się nowe dane. Wiersze są posortowane po adresie IP nadawcy, potem po porcie, typie i ID, więc ID jednego nadawcy są zgrupowane obok siebie (najpierw dane typu 0, potem inne typy) (IP jest powtórzone w każdym wierszu, żeby plik dało się filtrować w Excelu). Kodowanie UTF-8 z BOM, separator `;`. **Reset** czyści tabelę. Jeśli plik jest otwarty w innym programie (blokada), zapis jest ponawiany w następnym cyklu.

| Kolumna | Znaczenie |
|---|---|
| `ip_nadawcy`, `port`, `id_listy` | nadawca, port docelowy UDP, ID listy zmiennych (pole Index; dla typów ≠ 0 to Index z nagłówka, np. indeks obiektu przy SDO) |
| `typ`, `typ_opis` | typ wiadomości z nagłówka (0 = dane zmiennych) i jego nazwa |
| `pack_variables` | dla typów ≠ 0 oraz `flagi`, `suma_zadana`, `checksum`, `checksum_zmienny`, `liczba_zmiennych` wpisywane jest `-` (znaczenie tych pól znamy tylko dla danych typu 0). Dla typu 0: `TAK` – lista spakowana (Items > 1, SubIndex 0), `NIE` – niespakowana (SubIndex > 0, Items = 1), `?` – jeszcze nieokreślone (lista z jedną zmienną wygląda tak samo w obu trybach), `MIESZANA` – widziano oba warianty |
| `liczba_zmiennych` | spakowana: największe widziane Items; niespakowana: liczba różnych SubIndex widzianych do tej pory (rośnie, aż nadawca wyśle wszystkie) |
| `rozmiar_min_B`, `rozmiar_max_B` | rozmiar telegramu |
| `flagi`, `suma_zadana` | bajt flag (hex) i bit „suma kontrolna żądana” |
| `checksum`, `checksum_zmienny` | ostatni bajt sumy kontrolnej i informacja, czy się zmieniał (algorytm sumy nie jest publiczny – poprawność **nie** jest weryfikowana) |
| `licznik_ostatni`, `pakiety` | ostatni licznik telegramu i liczba odebranych pakietów |
| `pierwszy_pakiet`, `ostatni_pakiet` | czas lokalny |
| `karta_odbiorcza` | karta (nazwa i IP), na której ostatnio odebrano |
| `uzyte_w_regule`, `reguly` | `TAK`/`NIE` oraz lista reguł (numer + treść), które obejmują ten pakiet (nadawca, port i ID pasują do reguły) |

### Typy wiadomości NetVar (pole „typ”, bajty 4–7 nagłówka)

Pole *typ wiadomości* (w dokumentacji 3S nazwane „ID”) **nie jest identyfikatorem listy** – tym jest *Index* (bajty 8–9). Dla danych zmiennych sieciowych (PDO) typ wynosi zawsze **0**. Pozostałe wartości pochodzą z wyliczenia `NetVarOD_Service_Udp` z dokumentacji i oznaczają wiadomości usługowe, a nie wartości zmiennych. Program loguje je wszystkie (w tabeli i w CSV, z numerem i nazwą), ale **żadnego z nich nie interpretuje jako danych**.

Oznaczenia kolumny *Źródło*: **[dok]** – wprost z dokumentacji; **[wniosek]** – moja interpretacja nazwy (dokumentacja podaje tylko nazwę i nie opisuje szczegółów, więc traktuj to jako wskazówkę diagnostyczną, a nie specyfikację).

| Typ | Nazwa (`typ_opis`) | Znaczenie | Źródło |
|---|---|---|---|
| **0** | dane zmiennych (PDO) | Telegram z wartościami zmiennych listy o ID = Index. W wyliczeniu usług ten numer ma nazwę `ODStateFree`, ale w telegramach zmiennych oznacza po prostu „dane”. Jedyny typ, który niesie wartości zmiennych i dla którego program wylicza tryb pakowania, liczbę zmiennych, flagi i checksum | [dok] |
| **1** | ODReadRequest | Żądanie odczytu (usługa SDO / wymiana parametrów, *Parameter Manager*). Nie niesie wartości zmiennych | [dok] typ SDO, [wniosek] że to żądanie odczytu |
| **2** | ODReadRequestReply | Odpowiedź na żądanie odczytu | [wniosek] z nazwy |
| **3** | ODWriteRequest | Żądanie zapisu parametru | [wniosek] z nazwy |
| **4** | ODWriteRequestReply | Odpowiedź na żądanie zapisu | [wniosek] z nazwy |
| **5** | ODAcknowledgement | Potwierdzenie telegramu. Pojawia się, gdy na liście włączono *Use acknowledged transfer* (odbiorca potwierdza każdy telegram); bit 0 flag telegramu danych („żądanie potwierdzenia”) sygnalizuje taką opcję | [dok] potwierdzenia, [wniosek] powiązanie z tym typem |
| **6** | ODBootUpRequest | Prośba o bieżące wartości wysyłana po restarcie (opcja *Request at bootup*; nadawca odpowiada, gdy włączono *Answer bootup requests*). Rozsyłana po restarcie sterownika | [dok] prośby bootup |
| **20** | ODErrorReplyUnnown | Kod błędu odpowiedzi: nieznany (pisownia „Unnown” jak w dokumentacji) | [dok] nazwa, [wniosek] znaczenie |
| **21** | ODErrorReplyItems | Kod błędu: problem z liczbą elementów (Items) | [wniosek] |
| **22** | ODErrorReplyAccess | Kod błędu: brak dostępu do obiektu | [wniosek] |
| **23** | ODErrorReplyIdx | Kod błędu: nieprawidłowy indeks (Index) | [wniosek] |
| **24** | ODErrorReplySub | Kod błędu: nieprawidłowy podindeks (SubIndex) | [wniosek] |
| **25** | ODErrorReplyLen | Kod błędu: niewłaściwa długość | [wniosek] |
| **26** | ODErrorReplyWrongService | Kod błędu: niewłaściwa usługa | [wniosek] |
| **27** | ODErrorReplyTimeOut | Kod błędu: przekroczony czas oczekiwania | [wniosek] |
| **28** | ODErrorReplyCPUStopped | Kod błędu: procesor zatrzymany | [wniosek] |
| **100** | ODStateBusy | Stan „zajęty” | [dok] nazwa, [wniosek] znaczenie |
| inne | nieznany typ | Wartość spoza wyliczenia z dokumentacji (np. rozszerzenie producenta). Zapisywana jak pozostałe – pole `typ` pokazuje numer | – |

Jak program traktuje poszczególne rodzaje pakietów:

| Rodzaj pakietu | Monitor ID (tabela / CSV) | Liczniki w statusie | Reguła **bez** `id:` | Reguła **z** `id:` |
|---|---|---|---|---|
| Typ 0, długość zgodna | wiersz z pełnymi danymi (tryb pakowania, liczba zmiennych, flagi, checksum) | „telegramy danych” | przekazuje | przekazuje, gdy ID pasuje |
| Typ ≠ 0 (dowolny z powyższych) | wiersz z numerem i nazwą typu; kolumny danych mają `-` | „inne typy (≠ 0)” | przekazuje | **nie** przekazuje (tylko dane typu 0) |
| Typ 0, ale `Length` ≠ długość datagramu | brak wiersza (uszkodzony / niekompletny telegram) | „zła długość” | przekazuje | nie przekazuje |
| Brak sygnatury `00 2D 53 33` | brak wiersza | „nie-NetVar” | przekazuje | nie przekazuje |

Uwagi praktyczne:

- Dla typów ≠ 0 kolumna `id_listy` zawiera pole *Index* z nagłówka. Dokumentacja nie definiuje jego znaczenia dla wiadomości usługowych (przy SDO może to być indeks obiektu, a nie lista), więc nie utożsamiaj go z listą zmiennych. Pola *Items*, *SubIndex*, *Flags* i *Checksum* nie są dla tych typów interpretowane (stąd `-`); *długość*, *licznik*, czasy i liczba pakietów są zapisywane.
- Duża liczba wpisów `5 - ODAcknowledgement` zwykle oznacza, że na listach włączono **Use acknowledged transfer**. Pojedyncze `6 - ODBootUpRequest` pojawiają się po restarcie sterownika, jeśli włączono prośby bootup. Wpisy `1–4` wskazują na komunikację parametrów (Parameter Manager), a `20–28` i `100` na odpowiedzi diagnostyczne/błędy takiej komunikacji – to dobry punkt zaczepienia przy szukaniu problemów w sieci.
- Reguła z `id:` przekazuje wyłącznie dane typu 0, więc **potwierdzenia i prośby bootup nie zostaną przekazane** przez taką regułę. Jeśli odbiorcy po drugiej stronie mają je dostawać, dodaj osobną regułę bez `id:` dla tego nadawcy i portu (wtedy przekazywane są wszystkie pakiety z portu).

**Tabela w oknie statusu** (kliknięcie ikony → zakładka *Wykryte ID NetVar*) pokazuje te same dane na żywo; kolumna *Użyte w regule* zawiera numery reguł i ich cele. W nagłówku okna są liczniki: poprawne telegramy, odrzucone (sygnatura OK, ale typ ≠ 0 lub zła długość), pakiety bez sygnatury NetVar oraz liczba pominiętych wpisów po osiągnięciu limitu.

**Limity.** Liczba wpisów (nadawca + port + typ + ID) jest ograniczona ustawieniem *Maks. liczba wpisów* (domyślnie 1024, zakres 16–10000); po jego osiągnięciu nowe wpisy są pomijane do Resetu (ostrzeżenie w logu, licznik „POMINIĘTE” w statusie). Plik CSV zawiera wszystkie wpisy, a tabela w trayu pokazuje pierwsze 1024 (pozostałe są tylko w CSV). Pamięć na wpis jest niewielka (SubIndex są przechowywane kompaktowo), ale przy limicie rzędu 10000 i bardzo rozbudowanych listach zużycie może sięgać dziesiątek MB. Nowo wykryte wpisy są też zapisywane w logu usługi (do 200 na uruchomienie).

## Liczniki

Na regułę obowiązuje zależność **odebrane = przekazane + błędy + pominięte**:

- *odebrane* – pakiety dopasowane do reguły,
- *przekazane* – wysłane poprawnie na wszystkie wyjścia,
- *błędy* – wysyłka nie powiodła się choć na jednym wyjściu lub nie ma żadnego wyjścia (w nawiasie kod ostatniego błędu),
- *pominięte* – celowo nie wysłane (limit `max_pps`, ochrona przed pętlą),
- *dane odebrane/wysłane* – suma bajtów payloadu; wysłane liczone po każdym wyjściu, więc broadcast na dwie karty daje dwukrotność.

Liczniki ogólne: *przechwycone* (przez filtr WinDivert), *bez reguły* (uszkodzone, sfragmentowane, bez pasującej reguły), *pętla / karty wyłączone* (pakiety z własnego adresu i z kart z wyłączonym odbiorem).

## Identyfikacja interfejsów sieciowych

**Odbiór.** WinDivert (warstwa `NETWORK`, `SNIFF`) obejmuje wszystkie interfejsy; filtr: `inbound and loopback == 0 and ip and udp and (udp.DstPort == P1 or ...)`. Każdy pakiet ma indeks interfejsu odbiorczego (`IfIdx`), który program zapisuje w regule i dopasowuje do listy kart. Pakiet z karty, na której **odbiór jest wyłączony**, jest odrzucany (liczony w „pętla / karty wyłączone”). Pakiety są widziane przed zaporą, więc port nie musi być otwarty. Nadawca i port są dopasowywane w kodzie.

**Wyjście.** Lista kart (`GetAdaptersAddresses`: IPv4, stan *Up*, bez loopbacku, z prefiksem, GUID i wyborem Odbiór/Wysyłanie) jest sprawdzana co 5 s i po błędzie wysyłki. **Gniazda są odtwarzane tylko wtedy, gdy lista kart faktycznie się zmieniła** (albo gdy dana reguła miała błąd wysyłki), więc port źródłowy nie zmienia się bez potrzeby. Tryb wyjścia na regułę:

| Adres docelowy | Wybór |
|---|---|
| `255.255.255.255` | po jednym gnieździe na każdą aktywną kartę z włączonym wysyłaniem, **bez karty odbiorczej** |
| broadcast kierowany, np. `192.168.1.255` | karta z tą podsiecią |
| unicast | karta z tablicy routingu (`GetBestInterfaceEx`) |
| trasa przez kartę z wyłączonym wysyłaniem | pakiet odrzucany (błąd) |
| inne (adres lokalny, brak trasy) | wybiera system |

Gniazdo jest przypięte do karty przez `bind()` na jej adres oraz `IP_UNICAST_IF` (działa też dla broadcastu); `SO_BROADCAST` włączone. Przekazywana jest zawartość datagramu w nowym pakiecie – adres źródłowy to adres karty wyjściowej, port efemeryczny.

## Kompilacja (Code::Blocks + MinGW-w64, 64 bity)

1. Otwórz `NetVarRepeater.cbp`, kompilator GNU GCC (MinGW-w64 x86_64, GCC ≥ 8).
2. Zbuduj **Service** i **Tray** (lub *Build → Select target → All*).

| | Service | Tray |
|---|---|---|
| Kompilator | `-std=c++17 -O2 -Wall -Wextra -Wno-cast-function-type -m64 -D_WIN32_WINNT=0x0601` | to samo + `-DUNICODE -D_UNICODE` |
| Linker | `-static -static-libgcc -static-libstdc++ -s` | to samo + `-mwindows -municode` |
| Biblioteki | `ws2_32 iphlpapi advapi32` | `shell32 user32 gdi32 comctl32 iphlpapi advapi32` |

WinDivert jest ładowany dynamicznie – nie trzeba go linkować.

## Instalacja

1. Pobierz **WinDivert 2.2.x (x64)** z https://reactos.org/windivert.html; `WinDivert.dll` i `WinDivert64.sys` skopiuj do katalogu projektu (obok exe i `.bat`).
2. `install.bat` **jako administrator**: tworzy usługę (auto-start, SYSTEM, restart po awarii), katalog `C:\ProgramData\NetVarRepeater` z prawem zapisu dla użytkowników, autostart ikony (`HKLM\...\Run`) i uruchamia usługę.
3. Nie przenoś katalogu po instalacji – w razie potrzeby uruchom `install.bat` ponownie. Usunięcie: `uninstall.bat`.
4. Test bez instalacji: `sc stop NetVarRepeater`, potem `NetVarRepeaterService.exe --console` w konsoli administratora.

Antywirusy mogą oznaczać `WinDivert64.sys` jako podejrzany – może być potrzebny wyjątek.

## Architektura

```
tray.exe --(named pipe \\.\pipe\NetVarRepeater, 3 wątki serwera)--> service.exe
                                                                       |
                       WinDivert SNIFF (kopia pakietów) <--------------+--> gniazda UDP (bind + IP_UNICAST_IF)
```

Pipe: polecenia `STATUS / START / STOP / RESET / NETVAR` (tabela wykrytych ID); dostęp: zalogowani użytkownicy (odczyt/zapis), administratorzy i SYSTEM (pełny), klienci zdalni odrzucani. Wątek nadzorczy ponawia start po błędzie.

## Ograniczenia

- NetVar: algorytm sumy kontrolnej nie jest publicznie opisany – monitor zapisuje tylko jej bajt i informację o zmienności. Tryb „pack variables” bywa nierozstrzygalny dla list z jedną zmienną. Przy listach niespakowanych liczba zmiennych jest wyliczana z różnych SubIndex i może rosnąć w czasie. Telegramy zawierające tylko część listy (fragmentacja zmiennych) są liczone według pól nagłówka.

- Tylko IPv4; sfragmentowane datagramy IP nie są składane.
- Pakiety nadane z tego samego komputera (loopback) nie są przekazywane.
- Każdy zalogowany użytkownik może przez tray zmienić konfigurację i sterować usługą (działa jako SYSTEM). W środowisku wieloużytkownikowym zawęź uprawnienia katalogu `ProgramData\NetVarRepeater` i SDDL pipe'a w `service.cpp`.
- Rozpoznawanie kart wirtualnych służy tylko do ustawienia wartości domyślnej (heurystyka); nietypowa karta może zostać źle sklasyfikowana – popraw ją w zakładce *Karty sieciowe*.
- Duży limit logu (do 1024 MB) oznacza, że *Otwórz log* w Notatniku może być wolne – użyj wtedy *Otwórz folder logu*.
- Pierwsze pakiety tuż po starcie systemu mogą zakończyć się błędem wysyłki, jeśli sieć nie ma jeszcze adresu IP.
