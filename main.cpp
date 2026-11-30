#include <windows.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <iomanip>
#include <cstring>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Uzycie: " << argv[0] << " <sciezka_do_pliku.exe>\n";
        return 1;
    }

    std::ifstream file(argv[1], std::ios::binary | std::ios::ate);
    if (!file) {
        std::cerr << "Blad: Nie mozna otworzyc pliku.\n";
        return 1;
    }

    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    std::vector<char> buffer(size);
    if (!file.read(buffer.data(), size)) return 1;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buffer.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        std::cerr << "Blad: Brak sygnatury MZ.\n";
        return 1;
    }

    auto* ntBase = buffer.data() + dos->e_lfanew;
    DWORD ntSig = *reinterpret_cast<DWORD*>(ntBase);
    if (ntSig != IMAGE_NT_SIGNATURE) {
        std::cerr << "Blad: Brak sygnatury PE.\n";
        return 1;
    }

    auto* fileHeader = reinterpret_cast<IMAGE_FILE_HEADER*>(ntBase + sizeof(DWORD));
    auto* optMagic = reinterpret_cast<WORD*>(ntBase + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER));

    bool is64 = (*optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    std::cout << "Plik: " << argv[1] << "\n";
    std::cout << "Architektura: " << (is64 ? "x64 (PE32+)" : "x86 (PE32)") << "\n";
    std::cout << "Liczba sekcji: " << fileHeader->NumberOfSections << "\n";

    std::cout << std::hex << std::uppercase;
    if (is64) {
        auto* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(ntBase);
        std::cout << "Entry Point (RVA): 0x" << nt64->OptionalHeader.AddressOfEntryPoint << "\n";
        std::cout << "SectionAlignment:  0x" << nt64->OptionalHeader.SectionAlignment << "\n";
        std::cout << "FileAlignment:     0x" << nt64->OptionalHeader.FileAlignment << "\n";
        std::cout << "SizeOfImage:       0x" << nt64->OptionalHeader.SizeOfImage << "\n";
    } else {
        auto* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(ntBase);
        std::cout << "Entry Point (RVA): 0x" << nt32->OptionalHeader.AddressOfEntryPoint << "\n";
        std::cout << "SectionAlignment:  0x" << nt32->OptionalHeader.SectionAlignment << "\n";
        std::cout << "FileAlignment:     0x" << nt32->OptionalHeader.FileAlignment << "\n";
        std::cout << "SizeOfImage:       0x" << nt32->OptionalHeader.SizeOfImage << "\n";
    }

    auto* sec = reinterpret_cast<IMAGE_SECTION_HEADER*>(
        ntBase + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + fileHeader->SizeOfOptionalHeader
    );

    std::cout << "\n--- SEKCJE ---\n";
    for (int i = 0; i < fileHeader->NumberOfSections; ++i) {
        char name[9] = { 0 };
        std::memcpy(name, sec[i].Name, 8);
        std::cout << std::left << std::setw(10) << name
                  << " | RVA: 0x" << std::setw(8) << sec[i].VirtualAddress
                  << " | RawOffset: 0x" << std::setw(8) << sec[i].PointerToRawData
                  << " | RawSize: 0x" << sec[i].SizeOfRawData << "\n";
    }

    return 0;
}
