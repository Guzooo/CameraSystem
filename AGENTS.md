WSKAZÓWKI DLA AGENTÓW
=====================

CEL PROJEKTU
============

Tworzymy lokalną aplikację do zarządzania kamerami IP. Pierwszy etap obejmuje backend oraz minimalne UI JavaFX: połączenie z kamerą, podgląd na żywo, listę nagrań dostępnych na kamerze i odtwarzanie nagrania.

USTALONE OGRANICZENIA I KIERUNEK
=================================

Użytkownik: jedna osoba, bez systemu kont w pierwszej wersji.

Pierwsze wydanie działa samodzielnie, lokalnie i łączy się bezpośrednio z kamerą.

Nie pobieramy ani nie archiwizujemy nagrań w pierwszej wersji.

Repozytorium ma być wielomodułowe, oparte o Gradle i importowalne w IntelliJ IDEA. Budowanie docelowo na Windowsie i Linuksie.

Preferuj Java. Kotlin jest dozwolony. Wybór wersji JDK i ostateczny podział modułów wymagają weryfikacji przed utworzeniem szkieletu.

W przyszłości możliwe są osobne UI desktopowe i Android oraz serwer. Nie implementuj ich bez osobnego uzgodnienia.

Serwer w przyszłości może przechowywać nagrania, analizować strumień i pośredniczyć w dostępie do kamer. Na dziś nie ma wymagań synchronizacji ani uzgodnionego protokołu klient-serwer.

Nie zakładaj UDP, FTP, RTSP ani HTTP przed potwierdzeniem w przechwyceniu i na urządzeniu.

ZASADY PRACY
============

Przed implementacją protokołu analizuj przechwycenia i zapisuj ustalenia, oddzielając obserwacje od hipotez. Nie ujawniaj ani nie kopiuj do dokumentacji sekretów, tokenów, haseł czy prywatnych danych z przechwycenia.

Jeśli brakuje modelu kamery, pełnego przechwycenia albo informacji potrzebnych do odtworzenia ruchu, poproś o nie zamiast zgadywać.

Oddziel logikę domenową i interfejsy od JavaFX oraz szczegółów konkretnego protokołu kamery.

Izoluj integrację z kamerą za adapterem lub interfejsem, aby można było testować pozostałą logikę bez urządzenia.

Preferuj małe, testowalne zmiany. Dodawaj testy dla logiki i parsowania protokołu. Nie wymagaj działającej kamery do standardowego zestawu testów.

Nie dodawaj kont, synchronizacji, serwera, archiwizacji nagrań, PTZ ani innych funkcji spoza uzgodnionego zakresu bez pytania.

Dane uwierzytelniające przechowuj przez magazyn poświadczeń systemu operacyjnego, jeśli wybrane rozwiązanie to umożliwia. Nigdy nie zapisuj haseł w kodzie, repozytorium, logach ani jawnych plikach konfiguracyjnych.

Nie loguj surowych pakietów ani treści zawierających poświadczenia. Traktuj przechwycenia sieciowe jako potencjalnie poufne i nie commituj ich bez wyraźnej zgody.

Dokumentację projektu pisz po polsku. W plikach .md stosuj zwykły tekst z separatorami złożonymi ze znaków równości, bez składni Markdown, tabel, list Markdown i bloków kodu Markdown.

USTALENIA Z ANALIZY PRZECHWYTENIA
==================================

Plik wireshark.txt był tekstowym eksportem strumienia. Nowy plik PCAPdroid_06_gru_09_55_38.pcap jest pełnym przechwyceniem raw IPv4 i zawiera 1962 pakiety.

W nowym PCAP-ie nie występuje adres 192.168.100.1. Występuje ruch pomiędzy 10.215.173.1 i 46.205.199.239. Najprawdopodobniej należy wyjaśnić translację VPN/NAT PCAPdroid albo wykonać przechwycenie w sieci lokalnej z widocznym adresem kamery.

Jeden przepływ TCP do portu 443 zawiera tylko próbę połączenia bez danych aplikacyjnych.

Główny ruch jest UDP:

    46.205.199.239:21111  ->  10.215.173.1:13029
    10.215.173.1:13029    ->  46.205.199.239:21111

Datagramy z portu 21111 mają własny nagłówek rozpoczynający się od F1 D0. Datagramy zwrotne rozpoczynają się od F1 D1.

W polu po F1 D0 występuje długość dwóch bajtów. Wartość długości plus cztery bajty początkowego nagłówka odpowiada długości datagramu, na przykład F1 D0 04 04 występuje w datagramie długości 1032 bajtów.

Małe datagramy zwrotne mają zwykle długość od 10 do 16 bajtów i wyglądają na potwierdzenia lub komunikaty związane z numeracją.

Duże datagramy zawierają dane binarne. W ich treści występują sekwencje 00 00 00 01 przypominające startowe kody NAL. Kodek i dokładny format składania obrazu nie są jeszcze potwierdzone.

W nowym PCAP-ie nie znaleziono tekstowych poleceń JSON LoginDev, AppointDev, GetDevInfo ani GetTfVideoList. Ten plik wygląda na przechwycenie etapu transmisji multimedialnej UDP, a nie etapu logowania i sterowania z poprzedniego pliku.

NOWE USTALENIA Z PCAP Z 05 GRUDNIA
===================================

Plik PCAPdroid_05_gru_22_12_51.pcap zawiera około 8,25 MB danych i 9943 pakiety. W tym przechwyceniu kamera 192.168.100.1 występuje bezpośrednio.

Główny przepływ lokalny to:

    192.168.100.1:11221  ->  10.215.173.1:14881
    10.215.173.1:14881  ->  192.168.100.1:11221

Komunikacja sterująca i multimedialna odbywa się przez UDP. Port UDP 11221 jest portem kamery w tym przechwyceniu. Występują także pakiety rozgłoszeniowe na port 32108 i połączenia do zdalnych hostów na port 32100. Ich znaczenie nie jest jeszcze potwierdzone.

W tym przechwyceniu występują JSON-y z poprzednio znalezionymi poleceniami oraz nowe polecenie DownloadFile.

DownloadFile
    Pobranie pliku wskazanego ścieżką po stronie kamery, z identyfikatorem użytkownika, pozycją początkową i stanem.

Zaobserwowana sesja obejmuje logowanie, przypisanie urządzenia, pobranie profili strumienia, informacji o urządzeniu, ustawień obrazu, otwarcie i zamknięcie podglądu, listę nagrań, odtwarzanie oraz pobieranie pliku.

TEST FTP
========

Wykonano kontrolę portów TCP 21 i 20 na adresie 192.168.100.1. Połączenia wygasły bez banera FTP. Próba połączenia przez klienta FTP oraz próba dostępu anonimowego również nie otrzymały odpowiedzi.

Nie ma potwierdzenia, że kamera udostępnia FTP. Nie należy zgadywać loginów ani haseł. Dostęp do nagrań wygląda obecnie na realizowany przez DownloadFile i PlaybackFile we własnym protokole UDP.

ZIDENTYFIKOWANE METODY Z WCZEŚNIEJSZEGO PRZECHWYCENIA
=====================================================

LoginDev
    Uwierzytelnienie urządzenia.

AppointDev
    Przypisanie lub rezerwacja urządzenia.

GetDevInfo
    Informacje o urządzeniu i sieci.

GetDevStream
    Dostępne profile strumienia.

GetDevVideoInfo
    Ustawienia obrazu.

OpenVideo
    Rozpoczęcie lub zakończenie podglądu oraz wybór strumienia.

GetTfVideoList
    Stronicowana lista nagrań.

PlaybackFile
    Rozpoczęcie lub zakończenie odtwarzania nagrania.

Nie znaleziono jeszcze potwierdzenia FTP, RTSP ani publicznego REST API.

PROPONOWANA STRUKTURA PROJEKTU
==============================

CameraSystem/
    settings.gradle
    build.gradle
    camera-domain/
    camera-protocol/
    camera-adapter/
    camera-application/
    camera-desktop/
    camera-test-support/
    docs/

camera-domain zawiera modele, błędy i interfejsy niezależne od platformy.

camera-protocol zawiera parser i serializer binarnych ramek, JSON, numerację oraz potwierdzenia.

camera-adapter zawiera transport TCP/UDP i adapter konkretnej kamery.

camera-application zawiera przypadki użycia: połączenie, live, lista nagrań i playback.

camera-desktop zawiera minimalny interfejs JavaFX.

camera-test-support zawiera fake camera i zanonimizowane fixture’y.

docs zawiera dokumentację bez przechwyceń i poświadczeń.

WERYFIKACJA ZMIAN
=================

Po zmianach uruchamiaj odpowiednie testy Gradle i sprawdzaj, czy build jest możliwy na docelowych systemach. Jeśli w środowisku brakuje JDK, zależności lub dostępu do kamery, jasno opisz, czego nie udało się zweryfikować.

Nie twierdź, że integracja z kamerą działa bez testu na rzeczywistym urządzeniu.

Nie traktuj samej dostępności portu jako potwierdzenia poprawnej integracji protokołu.
