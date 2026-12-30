WSKAZÓWKI DLA AGENTÓW
=====================

CEL PROJEKTU
============

Tworzymy lokalną aplikację do zarządzania kamerą IP. Pierwszy etap obejmuje połączenie z kamerą, podgląd na żywo, przeglądanie listy nagrań dostępnych na kamerze i odtwarzanie nagrania. Docelowe UI desktopowe ma być minimalną aplikacją JavaFX.

USTALONY ZAKRES I OGRANICZENIA
==============================

Użytkownik: jedna osoba, bez systemu kont w pierwszej wersji.

Pierwsze wydanie ma działać lokalnie, bez własnego serwera. To nie przesądza, że komunikacja aplikacji z kamerą zawsze odbywa się bezpośrednio w sieci lokalnej: oryginalna aplikacja używa PPCS i może korzystać z trybu LAN, P2P lub relay.

Zakres pierwszej wersji: połączenie, podgląd na żywo, stronicowana lista nagrań i odtwarzanie nagrania z kamery.

Aktualnym celem prac nad komunikacją jest proof of concept: aktywnie analizujemy PCAP-y, oś czasu działań w oryginalnej aplikacji i zachowanie rzeczywistej kamery, aby odtworzyć komunikację. Testy na kamerze są dozwolone; kamera jest urządzeniem testowym, a użytkownik może przywrócić jej ustawienia fabryczne w razie problemów. Eksperymentuj metodycznie, rejestruj dokładne żądania i odpowiedzi oraz odróżniaj potwierdzone fakty od hipotez. Przed celowym resetem fabrycznym lub destrukcyjną zmianą konfiguracji nadal uzyskaj zgodę.

Nie archiwizujemy nagrań. Polecenie DownloadFile zostało zaobserwowane, ale samo jego istnienie nie rozszerza zakresu aplikacji o pobieranie ani archiwizowanie plików. Nie implementuj tej funkcji bez osobnego uzgodnienia.

Bez kont, synchronizacji, własnego serwera, PTZ, analizy obrazu ani innych funkcji spoza uzgodnionego zakresu bez pytania.

Projekt jest wielomodułowy i oparty o Gradle; docelowo ma być importowalny w IntelliJ IDEA i budowalny na Windowsie oraz Linuksie. Preferuj Javę; Kotlin jest dozwolony.

W przyszłości mogą powstać osobne UI desktopowe i Android oraz serwer. Nie implementuj ich bez osobnego uzgodnienia. Nie zakładaj wymagań ani protokołu przyszłego klient-serwera.

USTALENIA O IMPLEMENTACJI ORYGINALNEJ APLIKACJI
================================================

Analiza statyczna pakietu XAPK tcam 1.1.6 wykazała, że aplikacja korzysta z biblioteki PPCS P2P (opakowanej m.in. przez PPCS_APIs i LuPPCSParseTool). Kod wywołuje funkcje inicjalizacji, wykrywania sieci, łączenia, odczytu, zapisu i zamknięcia sesji. Z analizy wynika ogólny przepływ obejmujący tryby LAN, P2P i relay.

To są obserwacje z analizy statycznej aplikacji, nie specyfikacja protokołu ani dowód, że można niezależnie odtworzyć połączenie. Implementacja natywna SDK, szczegóły jego inicjalizacji, kodowania, usługi pośredniczące i licencjonowanie nie zostały potwierdzone. Nie zakładaj, że protokół kamery to zwykły JSON po UDP/TCP, ani że aplikacja może działać bez PPCS lub równoważnego mechanizmu. Nie kopiuj bibliotek ani sekretów z XAPK.

W kodzie aplikacji znaleziono obsługę komend LoginDev, AppointDev, GetDevInfo, GetDevStream, GetDevVideoInfo, OpenVideo, GetTfVideoList, PlaybackFile i DownloadFile. To nazwy i ogólne role wywnioskowane z kodu aplikacji. Szczegóły wartości pól, odpowiedzi i reguł stanów wymagają dalszego potwierdzenia. Kod wskazuje, że podgląd/odtwarzanie i sterowanie korzystają z odrębnych ścieżek odbioru.

Ustalenia z analizy statycznej są odrębne od obserwacji w PCAP. Nie wyciągaj z nich wniosków o konkretnych portach, hostach, szyfrowaniu ani ruchu widocznym w danej sesji.

PODSUMOWANIE ANALIZY KOMUNIKACJI
================================

Analiza statyczna oryginalnej aplikacji wykazała użycie biblioteki PPCS P2P. Aplikacja korzysta z osobnych ścieżek komunikacji sterującej i odbioru mediów. Zaobserwowane operacje obejmują logowanie, przypisanie urządzenia, pobranie informacji i profili strumienia, podgląd na żywo, listę nagrań oraz odtwarzanie.

Aby rozpocząć komunikację z kamerą w sieci 192.168.100.0/24, klient rozsyła broadcast sieciowy na adres 192.168.100.255. To jest właściwy broadcast dla sieci kamery; nie zastępuj go adresem limited broadcast 255.255.255.255. Przy wysłaniu broadcastu wiąż go z interfejsem sieci kamery, aby nie wyszedł inną trasą. Nie traktuj portu jako części adresu broadcast ani nie zakładaj numeru portu dla broadcastu. Odpowiedź kamery i dalsza komunikacja mogą zawierać informacje o portach; ustalaj je z odebranych pakietów i potwierdzonych obserwacji. Nie myl ramek wysyłanych przez kamerę na broadcast z żądaniem klienta: kierunek i format każdego pakietu muszą wynikać z PCAP lub innego potwierdzonego źródła.

W analizie aplikacji znaleziono także operację DownloadFile. Nie należy mylić jej z odtwarzaniem ani traktować jako uzgodnienia funkcji pobierania w naszym zakresie.

Szczegóły protokołu należy opierać na analizie aplikacji, przechwyceniach i testach urządzenia. Nie przenoś do dokumentacji projektu przypadkowych adresów, portów ani szczegółów konkretnego przechwycenia, jeśli nie są potrzebne do implementacji i potwierdzone jako istotne. Nie wyciągaj wniosków o wymaganym transporcie lub topologii z pojedynczego PCAP-u.

Usługa FTP jest dostępna, ale chroniona hasłem. Na razie pomijamy FTP, lecz nie uznajemy tej drogi za odrzuconą. Nie zgaduj ani nie próbuj łamać poświadczeń. Do tematu wróć tylko po uzyskaniu prawidłowych danych dostępowych lub odrębnej decyzji użytkownika.

Użytkownik potwierdził, że hasło komunikacyjne do kamery jest testowe i może być używane do prób PoC; podał je w rozmowie. Nie zapisuj go w repozytorium, dokumentacji, logach ani wynikach analizy. PCAP-y w repozytorium dotyczą tej samej kamery i konfiguracji, do której jest dostęp testowy. Użytkownik zmieni hasło przed podłączeniem kamery do sieci zewnętrznej.

ZASADY PRACY I BEZPIECZEŃSTWO
=============================

Przed implementacją protokołu oddzielaj obserwacje od hipotez. W ramach uzgodnionego proof of concept wolno przeprowadzać aktywne, kontrolowane próby na rzeczywistej kamerze i instalować potrzebne narzędzia w locie. Jeśli polecenie lub pakiet może zmienić konfigurację, skasować dane albo zresetować urządzenie, najpierw uzyskaj zgodę. Gdy brakuje informacji niezbędnych do bezpiecznej lub miarodajnej próby, zapytaj użytkownika.

Oddziel logikę domenową i interfejsy od JavaFX oraz szczegółów konkretnej integracji. Izoluj integrację z kamerą za adapterem/interfejsem, by resztę logiki dało się testować bez urządzenia.

Preferuj małe, testowalne zmiany. Dodawaj testy logiki i parserów. Standardowe testy nie mogą wymagać działającej kamery.

Przechwycenia i analiza aplikacji zawierają potencjalnie poufne dane. Nigdy nie ujawniaj ani nie kopiuj do kodu, dokumentacji, logów lub konfiguracji haseł, tokenów, identyfikatorów prywatnych ani innych sekretów. Nie commituj PCAP-ów ani surowych danych bez wyraźnej zgody. Nie loguj surowych pakietów ani treści zawierających poświadczenia.

Poświadczenia pobieraj z magazynu systemowego, jeśli wybrane rozwiązanie to umożliwia. Nie zapisuj haseł w kodzie, repozytorium, logach ani jawnych plikach konfiguracyjnych.

Dokumentację projektu pisz po polsku. W plikach .md stosuj zwykły tekst z separatorami złożonymi ze znaków równości, bez składni Markdown, tabel, list Markdown i bloków kodu Markdown.

PROPONOWANY PODZIAŁ MODUŁÓW
===========================

camera-domain: modele, błędy i interfejsy niezależne od platformy.

camera-protocol: parsowanie i serializacja protokołu dopiero w zakresie potwierdzonym dowodami; testy z bezpiecznymi, zanonimizowanymi fixture’ami.

camera-adapter: integracja transportowa i adapter konkretnej kamery. Nie zakładaj z góry TCP, UDP, PPCS ani bezpośredniego połączenia LAN jako kompletnego rozwiązania.

camera-application: przypadki użycia i orkiestracja.

camera-desktop: minimalny interfejs JavaFX.

camera-test-support: fake camera i zanonimizowane fixture’y.

docs: dokumentacja bez przechwyceń i poświadczeń.

WERYFIKACJA
===========

Po zmianach uruchamiaj odpowiednie testy Gradle. Sprawdzaj możliwość budowania na docelowych systemach, a ograniczenia środowiska jasno opisuj.

Nie twierdź, że integracja działa bez testu na rzeczywistym urządzeniu. Sama dostępność portu ani zgodność części obserwacji z kodem aplikacji nie potwierdza poprawnej integracji protokołu.
