SYSTEM ZARZĄDZANIA KAMERAMI
============================

Lokalna aplikacja do zarządzania kamerą IP: połączenia, podglądu na żywo, przeglądania nagrań zapisanych na kamerze i ich odtwarzania.

Pierwszy etap obejmuje backend oraz minimalny interfejs JavaFX. Projekt ma być wielomodułowy, oparty na Gradle i możliwy do importu w IntelliJ IDEA oraz budowania na Windowsie i Linuksie.

ZAKRES PIERWSZEJ WERSJI
=======================

Jedna osoba, bez kont i ról.

Bezpośrednie połączenie z kamerą, bez serwera.

Podgląd na żywo.

Stronicowana lista nagrań dostępnych na kamerze.

Odtwarzanie nagrania z kamery.

Bez pobierania i archiwizowania nagrań.

Bez PTZ, synchronizacji, analizy obrazu i innych funkcji spoza uzgodnionego zakresu.

ANALIZA PLIKÓW PRZECHWYCENIA
============================

Pierwszy plik wireshark.txt był tekstowym eksportem strumienia. Nowy plik PCAP:

PCAPdroid_06_gru_09_55_38.pcap

jest pełnym przechwyceniem pakietów w formacie raw IPv4. Zawiera 1962 pakiety o łącznym rozmiarze około 1,4 MB.

W nowym przechwyceniu nie występuje adres 192.168.100.1. Występuje natomiast ruch pomiędzy adresem lokalnym 10.215.173.1 a publicznym adresem 46.205.199.239. Może to oznaczać, że PCAPdroid przechwycił ruch po translacji VPN/NAT albo że przechwycenie pochodzi z innego trybu pracy aplikacji. Nie należy utożsamiać tych adresów bezpośrednio z kamerą.

Występuje jeden niepełny przepływ TCP do portu 443, bez danych aplikacyjnych.

Główny ruch jest UDP:

    46.205.199.239:21111  ->  10.215.173.1:13029
    10.215.173.1:13029    ->  46.205.199.239:21111

Ruch z portu 21111 do portu 13029 zawiera około 1,37 MB danych. Pakiety zwrotne zawierają około 2,8 KB danych sterujących lub potwierdzeń.

TRANSPORT UDP
=============

Pakiety UDP mają własny nagłówek. Zaobserwowana struktura rozpoczyna się od:

    F1 D0 <długość 2 bajty> D1 00 ...

Wartość długości obejmuje dane znajdujące się za pierwszymi czterema bajtami. Przykład:

    F1 D0 04 04 ...

występuje w datagramie o długości 1032 bajtów, czyli 4 bajty nagłówka plus 1028 bajtów danych.

Pakiety zwrotne rozpoczynają się od:

    F1 D1 <długość 2 bajty> D1 00 ...

Przykładowe pakiety zwrotne mają długość 10, 12, 14 albo 16 bajtów. Ich zawartość wygląda na potwierdzenia, numerację lub informacje o odebranych jednostkach.

W nagłówku występują również pola zmieniające się między pakietami. Jedno z nich prawdopodobnie pełni funkcję numeru sekwencyjnego. Dokładne znaczenie pól wymaga potwierdzenia na kilku osobnych sesjach.

DANE WIDEO
==========

Duże datagramy UDP zawierają dane binarne. W ich treści występują charakterystyczne sekwencje przypominające startowe kody jednostek NAL, między innymi 00 00 00 01. Nie jest jeszcze pewne, czy materiał jest zakodowany jako H.264, H.265, czy jako własny format zawierający dane kodeka.

Nie znaleziono w tym PCAP-ie tekstowych komunikatów JSON takich jak LoginDev, AppointDev, GetDevInfo albo GetTfVideoList. Oznacza to, że nowy plik przechwytuje przede wszystkim etap transmisji multimedialnej UDP, a nie wcześniejszą komunikację sterującą pokazaną w wireshark.txt.

NOWE PRZECHWYCENIE Z 05 GRUDNIA
================================

Plik PCAPdroid_05_gru_22_12_51.pcap zawiera około 8,25 MB danych i 9943 pakiety. Tym razem kamera 192.168.100.1 występuje bezpośrednio w przechwyceniu.

Główny ruch odbywa się przez UDP:

    192.168.100.1:11221  ->  10.215.173.1:14881
    10.215.173.1:14881  ->  192.168.100.1:11221

Kamera używa portu UDP 11221. W przechwyceniu znajdują się komunikaty sterujące JSON, dane podglądu oraz operacje na nagraniach. Wcześniejszy wniosek o porcie TCP 8000 nie opisuje tego przechwycenia.

Dodatkowo wykryto polecenie DownloadFile, które nie było wcześniej wymienione:

DownloadFile
    Żądanie pobrania wskazanego pliku z kamery, z identyfikatorem użytkownika, pozycją początkową i stanem.

Zaobserwowana kolejność obejmuje logowanie, przypisanie urządzenia, pobranie informacji o strumieniu, informacji o urządzeniu i ustawień obrazu, otwarcie podglądu, listę nagrań, odtwarzanie oraz pobieranie pliku.

W przechwyceniu znajdują się również połączenia rozgłoszeniowe na port 32108 oraz połączenia zdalne do portu 32100. Ich znaczenie nie zostało jeszcze jednoznacznie ustalone i nie powinny być obecnie traktowane jako wymagane dla podstawowej komunikacji lokalnej.

TEST FTP
========

Sprawdziłem połączenie z 192.168.100.1 na portach TCP 21 i 20. Kamera nie zwróciła banera FTP, a połączenia wygasły z powodu przekroczenia czasu.

Sprawdzenie FTP bez uwierzytelnienia oraz próba logowania anonimowego również nie uzyskały odpowiedzi. Nie ma podstaw, aby twierdzić, że kamera udostępnia FTP. Na obecnym etapie bardziej prawdopodobne jest, że dostęp do nagrań realizowany jest przez polecenia DownloadFile i PlaybackFile przesyłane własnym protokołem UDP.

Nie wykonywałem zgadywania loginów ani haseł, ponieważ mogłoby to zablokować urządzenie lub naruszyć jego stan bezpieczeństwa.

NIEPOTWIERDZONE ZAŁOŻENIA
=========================

Nie można jeszcze potwierdzić, że port UDP 21111 jest portem kamery. W przechwyceniu jest to port zdalnego hosta.

Nie można jeszcze potwierdzić, że port lokalny 13029 jest stałym portem aplikacji.

Nie potwierdzono RTSP, FTP ani publicznego REST API.

Nie potwierdzono jeszcze formatu logowania, ponieważ nowy PCAP nie zawiera komunikatów JSON z wcześniejszego pliku.

ZIDENTYFIKOWANE METODY Z WCZEŚNIEJSZEGO PRZECHWYCENIA
=====================================================

LoginDev
    Logowanie do urządzenia.

AppointDev
    Przypisanie lub rezerwacja urządzenia. Występują parametry stanu, strefy czasowej i czasu dzierżawy.

GetDevInfo
    Pobranie informacji o urządzeniu i sieci.

GetDevStream
    Pobranie dostępnych profili strumienia.

GetDevVideoInfo
    Pobranie ustawień obrazu, między innymi jasności i nasycenia.

OpenVideo
    Rozpoczęcie lub zakończenie podglądu oraz wybór strumienia.

GetTfVideoList
    Stronicowane pobieranie listy nagrań: nazwa, ścieżka po stronie kamery, rozmiar i czas.

PlaybackFile
    Rozpoczęcie lub zakończenie odtwarzania nagrania wskazanego ścieżką po stronie kamery.

DownloadFile
    Pobranie pliku wskazanego ścieżką po stronie kamery, z identyfikatorem użytkownika, pozycją początkową i stanem.

ODPOWIEDZIALNOŚĆ ZA DANE UWIERZYTELNIAJĄCE
===========================================

Przechwycenia zawierają dane uwierzytelniające przesyłane jawnie w protokole. Nie należy ich powielać w kodzie, dokumentacji, logach ani konfiguracji.

Hasła powinny być pobierane z magazynu poświadczeń systemu operacyjnego: Windows Credential Manager, macOS Keychain albo Linux Secret Service/libsecret.

Logowanie diagnostyczne musi redagować poświadczenia i nie może zapisywać surowych pakietów.

PROPONOWANA STRUKTURA PROJEKTU
==============================

CameraSystem/
    settings.gradle
    build.gradle
    gradle/
    camera-domain/
        Modele domenowe, błędy i interfejsy niezależne od platformy.
    camera-protocol/
        Parser i serializer binarnych ramek, JSON oraz testy protokołu.
    camera-adapter/
        Transport TCP/UDP i adapter konkretnej kamery.
    camera-application/
        Przypadki użycia i orkiestracja.
    camera-desktop/
        Minimalny interfejs JavaFX.
    camera-test-support/
        Fake camera i zanonimizowane fixture’y.
    docs/
        Dokumentacja projektu bez przechwyceń i poświadczeń.

Moduł camera-domain nie powinien zależeć od JavaFX, TCP ani UDP.

Moduł camera-protocol powinien izolować format ramek, długości, typy komunikatów, numerację, potwierdzenia i dekodowanie danych.

Moduł camera-adapter powinien ukrywać transport, time-outy, ponowne połączenia, obsługę utraty pakietów i redakcję logów.

KOLEJNE KROKI
=============

Uzyskać PCAP obejmujący jednocześnie uruchomienie aplikacji, logowanie i rozpoczęcie podglądu z widocznym adresem 192.168.100.1 albo potwierdzić mapowanie VPN/NAT stosowane przez PCAPdroid.

Porównać kilka sesji i ustalić znaczenie pól nagłówka F1 D0 oraz F1 D1.

Odtworzyć numerację i sposób potwierdzania pakietów UDP.

Zidentyfikować kodek oraz sposób składania jednostek wideo z datagramów.

Dopiero po tym utworzyć parser protokołu i adapter kamery.

BUDOWANIE
=========

Szkielet Gradle i instrukcje uruchamiania zostaną dodane po potwierdzeniu wersji JDK, bibliotek wideo i formatu protokołu. Na obecnym etapie nie ma jeszcze implementacji ani testów Gradle do uruchomienia.
