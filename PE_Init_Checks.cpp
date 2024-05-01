
#include <stdio.h>
#include "stucts.h"


int detect_file_format(FILE* file) {

	IMAGE_DOS_HEADER DOS_Header;
	WORD FILE_TYPE;

	fseek(file, 0, SEEK_SET);
	fread(&DOS_Header, sizeof(IMAGE_DOS_HEADER), 1, file);
	if (DOS_Header.e_magic != DOS_MAGIC) {
		printf("Not a PE file. Please load an appropriate file.\n");
		return 1;
	}

	//Getting offset to the new header
	int NT_offset = DOS_Header.e_lfanew;
	fseek(file, NT_offset, SEEK_SET);
	
	//Initializing space and loading NT_Magic ie "PE"
	DWORD NT_Magic = 0;
	fread(&NT_Magic, sizeof(DWORD), 1, file);

	if (NT_Magic != NT_MAGIC) {
		printf("Not a NT file. Tool lacks support as of now.\n");
		return 1;
	}
	
	//Setting file pointer to the offset of PE + size of NT header ie + sizeof(IMAGE_FILE_HEADER) 
	fseek(file,sizeof(IMAGE_FILE_HEADER), SEEK_CUR);

	//Reading first value at PE Machine to figure out file type
	fread(&FILE_TYPE, sizeof(WORD), 1, file);

	if (FILE_TYPE == NT_TYPE_64) {
		return 64;
	}
	else if(FILE_TYPE == NT_TYPE_32) {
		return 32;
	}
	else {
		return 1;
	}
}