// PE_Parser.cpp : This file contains the 'main' function. Program execution begins and ends there.
//

#include <iostream>
//#include <windows.h>
#include <stdio.h>
#include "PE_Init_Checks.h"
#include "stucts.h"
#include "PE_Helper_64.h"

int main(int argc, char* argv[])
{
	// Checking for args
	if (argc != 2) {
		printf("Usage : %s [Path to the binary here]\n", argv[0]);
		return 1;
	}
	int file_size = 1000;

	//Opening the file

	FILE* file;
	fopen_s(&file,argv[1],"rb");

	//Checking if file is opened

	if (!file) {
		printf("Error. Couldn't load file. Check if the file exists in said path.\n");
		return 1;
	}
	
	//Checking if it is a PE file , if yes, what (16/32/64) bit mode PE is it
	int file_format_ret_value = detect_file_format(file);
	if (file_format_ret_value == 1){
		printf("Error. File is not in the PE Format\n");
		return 1;
	}
	else if(file_format_ret_value == 32) {
		printf("DETECTED 32 BIT FORMAT\n");
		return 0;
	}
	else if (file_format_ret_value == 64) {
		printf("DETECTED 64 BIT FORMAT\n");
		PE64_print_info(file);

		return 0;
	}

}