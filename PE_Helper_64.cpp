#include <iostream>
#include "PE_Helper_64.h"
#include "stucts.h"
//#include <windows.h>
//#include <wincrypt.h>
#include <fstream>


#include <string>
#include <cmath>
#include <vector>



int no_of_sections;

PIMAGE_SECTION_HEADER Section_Headers;
IMAGE_OPTIONAL_HEADER64 Optional_Header;
PIMAGE_IMPORT_DESCRIPTOR IMPORT_TABLE;

void Search_Suspicious_Strings(FILE* file) {
    printf("\n--- Suspicious Strings & API References ---\n");

    // Move to the beginning of the file
    fseek(file, 0, SEEK_END);
    long fileSize = ftell(file);
    fseek(file, 0, SEEK_SET);

    std::vector<unsigned char> buffer(fileSize);
    fread(buffer.data(), 1, fileSize, file);

    std::string currentString;
    for (size_t i = 0; i < buffer.size(); i++) {
        // Check if character is printable (ASCII 32-126)
        if (buffer[i] >= 32 && buffer[i] <= 126) {
            currentString += (char)buffer[i];
        }
        else {
            if (currentString.length() >= 4) {
                // Check extracted string against known suspicious patterns
                if (currentString.find("http") != std::string::npos ||
                    currentString.find(".php") != std::string::npos ||
                    currentString.find("IsDebuggerPresent") != std::string::npos ||
                    currentString.find("CheckRemoteDebuggerPresent") != std::string::npos ||
                    currentString.find("Software\\Microsoft\\Windows\\CurrentVersion") != std::string::npos) {

                    printf("[!] Found: %s\n", currentString.c_str());
                }
            }
            currentString.clear();
        }
    }
}


double Calculate_Entropy(FILE* file, DWORD offset, DWORD size) {
    if (size == 0) return 0.0;
    std::vector<unsigned char> data(size);
    fseek(file, offset, SEEK_SET);
    fread(data.data(), 1, size, file);

    double entropy = 0;
    unsigned int counts[256] = { 0 };
    for (unsigned char b : data) counts[b]++;

    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / size;
            entropy -= p * (log(p) / log(2));
        }
    }
    return entropy;
}


bool Directory_Exists(int entry_index) {
    return (Optional_Header.DataDirectory[entry_index].VirtualAddress != 0 &&
        Optional_Header.DataDirectory[entry_index].Size > 0);
}

int Find_Section(int Virtual_Address) {
    int index = 0;
    for (int i = 0; i < no_of_sections; i++) {
        if (Virtual_Address >= Section_Headers[i].VirtualAddress && Virtual_Address < Section_Headers[i].VirtualAddress + Section_Headers[i].Misc.VirtualSize) {
            index = i;
            break;
        }
    }
    return index;
}


int Get_VA(int Virtual_Address, int index) {
    int Resolved_VA = Virtual_Address - Section_Headers[index].VirtualAddress + Section_Headers[index].PointerToRawData;
    return Resolved_VA;
}


int Print_DOS_Header(FILE* file) {
    IMAGE_DOS_HEADER DOS;
    fseek(file, 0, SEEK_SET);
    fread(&DOS, sizeof(DOS), 1, file);
    printf("DOS MAGIC HEADER : %02x\n", DOS.e_magic);
    printf("NT HEADER CAN BE FOUND AT :%d \nHEX : %02x <-----------> INT : %d\n", DOS.e_lfanew, DOS.e_lfanew, DOS.e_lfanew);
    fseek(file, DOS.e_lfanew, SEEK_SET);
    return 0;
}

int Print_Image_File_Header(FILE* file) {
    IMAGE_FILE_HEADER file_header;
    fseek(file, sizeof(DWORD), SEEK_CUR);
    fread(&file_header, sizeof(file_header), 1, file);
    printf("[*][*][*] IMAGE FILE HEADER CONTAINS\n");
    printf("Machine                  : %02x\n", file_header.Machine);//Need to add support for machine types
    printf("Number of Sections       : %02x\n", file_header.NumberOfSections);
    printf("TimeDateStamp            : %02x\n", file_header.TimeDateStamp);
    printf("Pointer to Symbol Table  : %02x\n", file_header.PointerToSymbolTable);
    printf("Number Of Symbols        : %02x\n", file_header.NumberOfSymbols);
    printf("Size of Optional Header  : %02x\n", file_header.SizeOfOptionalHeader);
    printf("Characteristics          : %02x\n", file_header.Characteristics);
    printf("Characteristics is still under more developlment");
    no_of_sections = file_header.NumberOfSections;
    return 0;
}


int Print_Optional_Header(FILE* file) {

    fread(&Optional_Header, sizeof(IMAGE_OPTIONAL_HEADER64) - sizeof(IMAGE_DATA_DIRECTORY[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]), 1, file);
    // I have subtracted the the size of the array of Image_Data_directory from the Optional Header size because we are only reading until the arrays, and not the array itself
    printf("Optional Header\n");
    printf("Magic                         : %d\n", Optional_Header.Magic);
    printf("MajorLinkerVersion            : %d\n", Optional_Header.MajorLinkerVersion);
    printf("MinorLinkerVersion            : %d\n", Optional_Header.MinorLinkerVersion);
    printf("SizeOfCode                    : %d\n", Optional_Header.SizeOfCode);
    printf("SizeOfInitializedData         : %d\n", Optional_Header.SizeOfInitializedData);
    printf("SizeOfUninitializedData       : %d\n", Optional_Header.SizeOfUninitializedData);
    printf("AddressOfEntryPoint           : %d\n", Optional_Header.AddressOfEntryPoint);
    printf("BaseOfCode                    : %d\n", Optional_Header.BaseOfCode);
    printf("ImageBase                     : %lld\n", Optional_Header.ImageBase);
    printf("SectionAlignment              : %d\n", Optional_Header.SectionAlignment);
    printf("FileAlignment                 : %d\n", Optional_Header.FileAlignment);
    printf("MajorOperatingSystemVersion   : %d\n", Optional_Header.MajorOperatingSystemVersion);
    printf("MinorOperatingSystemVersion   : %d\n", Optional_Header.MinorOperatingSystemVersion);
    printf("MajorImageVersion             : %d\n", Optional_Header.MajorImageVersion);
    printf("MinorImageVersion             : %d\n", Optional_Header.MinorImageVersion);
    printf("MajorSubsystemVersion         : %d\n", Optional_Header.MajorSubsystemVersion);
    printf("MinorSubsystemVersion         : %d\n", Optional_Header.MinorSubsystemVersion);
    printf("Win32VersionValue             : %d\n", Optional_Header.Win32VersionValue);
    printf("SizeOfImage                   : %d\n", Optional_Header.SizeOfImage);
    printf("SizeOfHeaders                 : %d\n", Optional_Header.SizeOfHeaders);
    printf("CheckSum                      : %d\n", Optional_Header.CheckSum);
    printf("Subsystem                     : %d\n", Optional_Header.Subsystem);
    printf("DllCharacteristics            : %d\n", Optional_Header.DllCharacteristics);
    printf("SizeOfStackReserve            : %lld\n", Optional_Header.SizeOfStackReserve);
    printf("SizeOfStackCommit             : %lld\n", Optional_Header.SizeOfStackCommit);
    printf("SizeOfHeapReserve             : %lld\n", Optional_Header.SizeOfHeapReserve);
    printf("SizeOfHeapCommit              : %lld\n", Optional_Header.SizeOfHeapCommit);
    printf("LoaderFlags                   : %d\n", Optional_Header.LoaderFlags);
    //printf("FTELL before RVA %d\n", ftell(file));
    printf("NumberOfRvaAndSizes           : %d\n", Optional_Header.NumberOfRvaAndSizes);
    return 0;
}


int Print_Data_Directory(FILE* file) {


    //printf("FTELL : 0x%02x", ftell(file));

    fread(&Optional_Header.DataDirectory, sizeof(Optional_Header.DataDirectory), 1, file);

    printf("\n\n\n DATA_DIRECTORIES \n");
    printf("Export Directory RVA                 : %x\n", Optional_Header.DataDirectory[EXPORT_DIRECTORY_ENTRY].VirtualAddress);
    printf("Export Directory Size                : %x\n", Optional_Header.DataDirectory[EXPORT_DIRECTORY_ENTRY].Size);
    printf("Import Directory RVA                 : %x\n", Optional_Header.DataDirectory[IMPORT_DIRECTORY_ENTRY].VirtualAddress);
    printf("Import Directory Size                : %x\n", Optional_Header.DataDirectory[IMPORT_DIRECTORY_ENTRY].Size);
    printf("Resource Directory RVA               : %x\n", Optional_Header.DataDirectory[RESOURCE_DIRECTORY_ENTRY].VirtualAddress);
    printf("Resource Directory Size              : %x\n", Optional_Header.DataDirectory[RESOURCE_DIRECTORY_ENTRY].Size);
    printf("Exception Directory RVA              : %x\n", Optional_Header.DataDirectory[EXCEPTION_DIRECTORY_ENTRY].VirtualAddress);
    printf("Exception Directory Size             : %x\n", Optional_Header.DataDirectory[EXCEPTION_DIRECTORY_ENTRY].Size);
    printf("Security Directory RVA               : %x\n", Optional_Header.DataDirectory[SECURITY_DIRECTORY_ENTRY].VirtualAddress);
    printf("Security Directory Size              : %x\n", Optional_Header.DataDirectory[SECURITY_DIRECTORY_ENTRY].Size);
    printf("Relocation Directory RVA             : %x\n", Optional_Header.DataDirectory[RELOCATION_DIRECTORY_ENTRY].VirtualAddress);
    printf("Relocation Directory Size            : %x\n", Optional_Header.DataDirectory[RELOCATION_DIRECTORY_ENTRY].Size);
    printf("Debug Directory RVA                  : %x\n", Optional_Header.DataDirectory[DEBUG_DIRECTORY_ENTRY].VirtualAddress);
    printf("Debug Directory Size                 : %x\n", Optional_Header.DataDirectory[DEBUG_DIRECTORY_ENTRY].Size);
    printf("Architecture Directory RVA           : %x\n", Optional_Header.DataDirectory[ARCHITECTURE_DIRECTORY_ENTRY].VirtualAddress);
    printf("Architecture Directory Size          : %x\n", Optional_Header.DataDirectory[ARCHITECTURE_DIRECTORY_ENTRY].Size);
    printf("Global Ptr Directory RVA             : %x\n", Optional_Header.DataDirectory[GLOBAL_PTR_DIRECTORY_ENTRY].VirtualAddress);
    printf("Global Ptr Directory Size            : %x\n", Optional_Header.DataDirectory[GLOBAL_PTR_DIRECTORY_ENTRY].Size);
    printf("TLS Directory RVA                    : %x\n", Optional_Header.DataDirectory[TLS_DIRECTORY_ENTRY].VirtualAddress);
    printf("TLS Directory Size                   : %x\n", Optional_Header.DataDirectory[TLS_DIRECTORY_ENTRY].Size);
    printf("Configuration Directory RVA          : %x\n", Optional_Header.DataDirectory[CONFIGURATION_DIRECTORY_ENTRY].VirtualAddress);
    printf("Configuration Directory Size         : %x\n", Optional_Header.DataDirectory[CONFIGURATION_DIRECTORY_ENTRY].Size);
    printf("Bound Import Directory RVA           : %x\n", Optional_Header.DataDirectory[BOUND_IMPORT_DIRECTORY_ENTRY].VirtualAddress);
    printf("Bound Import Directory Size          : %x\n", Optional_Header.DataDirectory[BOUND_IMPORT_DIRECTORY_ENTRY].Size);
    printf("Import Address Table Directory RVA   : %x\n", Optional_Header.DataDirectory[IMPORT_ADDRESS_TABLE_DIRECTORY_ENTRY].VirtualAddress);
    printf("Import Address Table Directory Size  : %x\n", Optional_Header.DataDirectory[IMPORT_ADDRESS_TABLE_DIRECTORY_ENTRY].Size);
    printf("Delay Import Directory RVA           : %x\n", Optional_Header.DataDirectory[DELAY_IMPORT_DIRECTORY_ENTRY].VirtualAddress);
    printf("Delay Import Directory Size          : %x\n", Optional_Header.DataDirectory[DELAY_IMPORT_DIRECTORY_ENTRY].Size);
    printf("NET Metadata Directory RVA           : %x\n", Optional_Header.DataDirectory[NET_METADATA_DIRECTORY_ENTRY].VirtualAddress);
    printf("NET Metadata Directory Size          : %x\n", Optional_Header.DataDirectory[NET_METADATA_DIRECTORY_ENTRY].Size);

    return 0;
}


int Print_Section_Header(FILE* file) {
    Section_Headers = new IMAGE_SECTION_HEADER[no_of_sections];

    for (int i = 0; i < no_of_sections; i++) {
        fread(&Section_Headers[i], sizeof(IMAGE_SECTION_HEADER), 1, file);
        printf("Name of the section: %s\n", Section_Headers[i].Name);
        printf("Virtual Size of the section: %d\n", Section_Headers[i].Misc.VirtualSize);
        printf("Virtual Address of the section: %d\n", Section_Headers[i].VirtualAddress);
        printf("Size of Raw Data of the section: %d\n", Section_Headers[i].SizeOfRawData);
        printf("Pointer to Raw Data of the section: %d\n", Section_Headers[i].PointerToRawData);
        printf("Pointer to Relocations of the section: %d\n", Section_Headers[i].PointerToRelocations);
        printf("Pointer to Linenumbers of the section: %d\n", Section_Headers[i].PointerToLinenumbers);
        printf("Number of Relocations of the section: %d\n", Section_Headers[i].NumberOfRelocations);
        printf("Number of Linenumbers of the section: %d\n", Section_Headers[i].NumberOfLinenumbers);
        printf("Characteristics of the section: %lu\n\n\n", Section_Headers[i].Characteristics);
    }
    return 0;
}


int Print_Import_Directory(FILE* file) {

    int Import_Directory_VA = Get_VA(Optional_Header.DataDirectory[IMPORT_DIRECTORY_ENTRY].VirtualAddress, Find_Section(Optional_Header.DataDirectory[IMPORT_DIRECTORY_ENTRY].VirtualAddress));
    printf("\n\nIMPORT DIRECTORY OFFSET : 0x%02x\n", Import_Directory_VA);
    int import_count = 0;
    IMAGE_IMPORT_DESCRIPTOR Current_Import_Directory;
    while (true) {
        int VA_of_current_import_directory = import_count * sizeof(IMAGE_IMPORT_DESCRIPTOR) + Import_Directory_VA;
        fseek(file, VA_of_current_import_directory, SEEK_SET);
        fread(&Current_Import_Directory, sizeof(IMAGE_IMPORT_DESCRIPTOR), 1, file);
        if (Current_Import_Directory.Name == 0x00000000 && Current_Import_Directory.FirstThunk == 0x00000000) {
            break;
        }
        import_count++;
    }
    IMPORT_TABLE = new IMAGE_IMPORT_DESCRIPTOR[import_count];
    //printf("IMPORT COUNT = %d", import_count);
    for (int i = 0; i < import_count; i++) {
        int current_va = i * sizeof(IMAGE_IMPORT_DESCRIPTOR) + Import_Directory_VA;
        fseek(file, current_va, SEEK_SET);
        fread(&IMPORT_TABLE[i], sizeof(IMAGE_IMPORT_DESCRIPTOR), 1, file);
    }
    
 
    printf("\n\n\n ********** IMPORT TABLE ********* \n\n\n");

    for (int i = 0; i < import_count; i++) {
        int Name_VA = Get_VA(IMPORT_TABLE[i].Name, Find_Section(IMPORT_TABLE[i].Name));
        int Name_len = 0;
        while (true)
        {
            char curr;
            fseek(file, Name_VA + Name_len, SEEK_SET);
            fread(&curr, sizeof(char), 1, file);
            
            if (curr > 32 && curr < 126) printf("%c", curr);
            else if (curr == 0x00) {
                break;
            }
            else printf("%d", curr);
            Name_len++;
        }
        
        char* Name = new char[Name_len + 1];
        fseek(file, Name_len, SEEK_SET);
        fread(Name, (Name_len * sizeof(char)) + 1, 1, file);
        printf("   * %s:\n", Name);
        delete[] Name;

        printf("       ILT RVA: 0x%X\n", IMPORT_TABLE[i].DUMMYUNIONNAME.OriginalFirstThunk);
        printf("       IAT RVA: 0x%X\n", IMPORT_TABLE[i].FirstThunk);


        if (IMPORT_TABLE[i].TimeDateStamp == 0) {
            printf("       Bound : FALSE\n");

        }
        else printf("       Bound : TRUE\n");
        printf("\n");

        int ILT_VA = Get_VA(IMPORT_TABLE[i].DUMMYUNIONNAME.OriginalFirstThunk, Find_Section(IMPORT_TABLE[i].DUMMYUNIONNAME.OriginalFirstThunk));
        int ILT_count = 0;

        while (true) {

            ILT_ENTRY_64 current_ilt_entry;
            DWORD Hint_RVA = 0;
            DWORD ordinal = 0;


            fseek(file, ILT_VA + ILT_count * sizeof(QWORD), SEEK_SET);
            fread(&current_ilt_entry, sizeof(ILT_ENTRY_64), 1, file);

            BYTE Ord_or_not = current_ilt_entry.ORDINAL_NAME_FLAG;

            if (Ord_or_not == 0x0) {
                Hint_RVA = current_ilt_entry.FIELD.HINT_NAME_TABLE;
            }
            else if (Ord_or_not == 0x1) {
                ordinal = current_ilt_entry.FIELD.ORDINAL;
            }
            if (Ord_or_not == 0 && Hint_RVA == 0 && ordinal == 0) {
                break;
            }
            printf("\n       Entry:\n");
           

            if (Ord_or_not == 0) {
                IMAGE_IMPORT_BY_NAME current_function_entry;
                DWORD current_function_entry_VA = Get_VA(Hint_RVA, Find_Section(Hint_RVA));

                fseek(file, current_function_entry_VA, SEEK_SET);
                fread(&current_function_entry,sizeof(IMAGE_IMPORT_BY_NAME), 1, file);
                printf("       NAME : %s\n", current_function_entry.Name);
                printf("       RVA  : 0x%X\n", current_function_entry_VA);
                printf("       HINT : 0x%X\n", current_function_entry.Hint);

            }
            else if (Ord_or_not == 1) {
                printf("       Function Ordinal : 0x%X", ordinal);
            }
            else {
                printf("problem\n");
                printf(" ----- %d \n", ILT_count);
            }
            ILT_count++;
        }
        printf("\n   ---------------------- \n\n");
        printf("\n   ---------------------- \n\n");
        printf("\n   ---------------------- \n\n");
    }
    return 0;
}


int Print_Export_Directory(FILE* file) {
    IMAGE_EXPORT_DIRECTORY Export_directory;
    int Export_Directory_VA = Get_VA(Optional_Header.DataDirectory[EXPORT_DIRECTORY_ENTRY].VirtualAddress, Find_Section(Optional_Header.DataDirectory[EXPORT_DIRECTORY_ENTRY].VirtualAddress));

    fseek(file,Export_Directory_VA,SEEK_SET);
    fread(&Export_directory, sizeof(Export_directory), 1, file);
    printf("IMAGE_EXPORT_DIRECTORY\n");
    printf("  Characteristics: 0x%X\n", Export_directory.Characteristics);
    printf("  TimeDateStamp: 0x%X\n", Export_directory.TimeDateStamp);
    printf("  MajorVersion: 0x%X\n", Export_directory.MajorVersion);
    printf("  MinorVersion: 0x%X\n", Export_directory.MinorVersion);
    printf("  Name: 0x%X\n", Export_directory.Name);
    printf("  Base: 0x%X\n", Export_directory.Base);
    printf("  NumberOfFunctions: 0x%X\n", Export_directory.NumberOfFunctions);
    printf("  NumberOfNames: 0x%X\n", Export_directory.NumberOfNames);
    printf("  AddressOfFunctions: 0x%X\n", Export_directory.AddressOfFunctions);
    printf("  AddressOfNames: 0x%X\n", Export_directory.AddressOfNames);
    printf("  AddressOfNameOrdinals: 0x%X\n", Export_directory.AddressOfNameOrdinals);

    int Export_Address_Table_VA = Get_VA(Export_directory.AddressOfFunctions, Find_Section(Export_directory.AddressOfFunctions));    

    int Name_Table_VA = Get_VA(Export_directory.AddressOfNames, Find_Section(Export_directory.AddressOfNames));

    int Ordinal_Table_VA = Get_VA(Export_directory.AddressOfNameOrdinals, Find_Section(Export_directory.AddressOfNameOrdinals));

    char funcname[100];

    int funcname_len = 0;
    DWORD curr;
    DWORD delta = 0;
    DWORD Function_Address;
    for (int i = 0; i < Export_directory.NumberOfNames; i++)
    {

        char name[100];
        fseek(file, Name_Table_VA + i * sizeof(DWORD), SEEK_SET);
        fread(&curr, sizeof(DWORD), 1, file);
        int Name_VA = Get_VA(curr, Find_Section(curr));
        fseek(file, Name_VA, SEEK_SET);
        fread(name, sizeof(name), 1, file);
        printf("            %s  \n", name);


    }
    return 0;



}
void Display_Menu() {
    printf("\n================ PE64 PARSER MENU ================\n");
    printf("1. Print All Headers (DOS, File, Optional)\n");
    printf("2. Print Section Headers\n");
    printf("3. Print Import Directory\n");
    printf("4. Print Export Directory\n");
    printf("5. Print Data Directories Summary\n");
	printf("6. Perform Entropy Analysis\n");
    printf("0. Exit\n");
    printf("==================================================\n");
    printf("Select an option: ");
}
int PE64_print_info(FILE* file) {
    // Initial mandatory parsing to populate global structs
    Print_DOS_Header(file);
    Print_Image_File_Header(file);
    Print_Optional_Header(file);
    Print_Data_Directory(file); // Populates DataDirectory array
    Print_Section_Header(file); // Populates Section_Headers array

    int choice = -1;
    while (choice != 0) {
        Display_Menu();
        if (scanf_s("%d", &choice) != 1) break;

        switch (choice) {
        case 1:
            fseek(file, 0, SEEK_SET); // Reset for clean print
            Print_DOS_Header(file);
            Print_Image_File_Header(file);
            Print_Optional_Header(file);
            break;
        case 2:

            Print_Section_Header(file);
            break;
        case 3:
            if (Directory_Exists(IMPORT_DIRECTORY_ENTRY)) {
                Print_Import_Directory(file);
            }
            else {
                printf("\n[!] No Import Directory found in this file.\n");
            }
            break;
        case 4:
            if (Directory_Exists(EXPORT_DIRECTORY_ENTRY)) {
                Print_Export_Directory(file);
            }
            else {
                printf("\n[!] No Export Directory found in this file (Common for EXEs).\n");
            }
            break;
        case 5:
            Print_Data_Directory(file);
            break;
        case 6: { // Entropy Analysis Option
            printf("\n--- Entropy Analysis Report ---\n");

            for (int i = 0; i < no_of_sections; i++) {
                double e = Calculate_Entropy(file, Section_Headers[i].PointerToRawData, Section_Headers[i].SizeOfRawData);
                printf("\nSection: %s\n", Section_Headers[i].Name);
                printf("  Entropy: %.4f ", e);

                if (e > 7.0) printf("[!] SUSPICIOUS: High Entropy (Likely Packed/Encrypted)\n");
                else printf("(Normal)\n");

                // Expansion check
                if (Section_Headers[i].Misc.VirtualSize > (Section_Headers[i].SizeOfRawData * 2)) {
                    printf("  [!] SUSPICIOUS: Large virtual expansion detected.\n");
                }

                // Permission check
                if ((Section_Headers[i].Characteristics & 0x20000000) &&
                    (Section_Headers[i].Characteristics & 0x80000000)) {
                    printf("  [!] SUSPICIOUS: Section is both Writable and Executable (W^X Violation).\n");
                }
            }
            Search_Suspicious_Strings(file);
            break;
        }
        case 0:
            printf("Exiting...\n");
            break;
        default:
            printf("Invalid option.\n");
        }
    }
    return 0;
}
