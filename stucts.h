#pragma once


//Magic numbers
#define DOS_MAGIC 0x5A4D
#define NT_MAGIC 0x4550


//File Type
#define NT_TYPE_64 0x020B
#define NT_TYPE_32 0x010B

//Machine type
#define IMAGE_FILE_MACHINE_I386 0x014c //x86
#define IMAGE_FILE_MACHINE_IA64 0x0200 // Intel Itanium
#define IMAGE_FILE_MACHINE_AMD64 0x8664 //x64 AMD



typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned long DWORD;
typedef unsigned long long QWORD;
typedef unsigned long LONG;
typedef __int64 LONGLONG;
typedef unsigned __int64 ULONGLONG;
typedef unsigned long ULONG;
typedef unsigned short USHORT;


#define IMAGE_SIZEOF_SHORT_NAME 		8


#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16

#define EXPORT_DIRECTORY_ENTRY 0
#define IMPORT_DIRECTORY_ENTRY 1
#define RESOURCE_DIRECTORY_ENTRY 2
#define EXCEPTION_DIRECTORY_ENTRY 3
#define SECURITY_DIRECTORY_ENTRY 4
#define RELOCATION_DIRECTORY_ENTRY 5
#define DEBUG_DIRECTORY_ENTRY 6
#define ARCHITECTURE_DIRECTORY_ENTRY 7
#define GLOBAL_PTR_DIRECTORY_ENTRY 8
#define TLS_DIRECTORY_ENTRY 9
#define CONFIGURATION_DIRECTORY_ENTRY 10
#define BOUND_IMPORT_DIRECTORY_ENTRY 11
#define IMPORT_ADDRESS_TABLE_DIRECTORY_ENTRY 12
#define DELAY_IMPORT_DIRECTORY_ENTRY 13
#define NET_METADATA_DIRECTORY_ENTRY 14
    

typedef struct _IMAGE_DOS_HEADER
{
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER, * PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
} IMAGE_FILE_HEADER, * PIMAGE_FILE_HEADER;




typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY, * PIMAGE_DATA_DIRECTORY;