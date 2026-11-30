# Modyfikacja pliku w formacie PE (x86 / x64)

Narzędzie CLI w C++20 do analizy i modyfikacji plików wykonywalnych PE (Portable Executable) bez ciężkich zależności zewnętrznych (oparte na `<winnt.h>` i STL).

## Autorzy
- Jakub Rozwadowski (parser, walidacja, CLI)
- Wiktor Mróz (dodawanie sekcji, stuby x86/x64, testy)

## Aktualny status
- [x] Analiza struktury PE32 / PE32+
- [x] Konfiguracja środowiska (VS 2022, CMake, NASM, PE-bear, x64dbg, VM Win10)
- [x] Prototyp parsera nagłówków i sekcji (`src/main.cpp`)
- [x] Ręczny PoC wstrzyknięcia sekcji `.inject` ze skokiem `JMP rel32` (zgodny z ASLR)
- [ ] Implementacja modułu buildera sekcji i patchera payloadu
