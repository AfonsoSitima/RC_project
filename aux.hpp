#ifndef AUX_HPP
#define AUX_HPP

#include <cstring>
#include <iostream>
#include <filesystem>

using namespace std;

#define STANDARD_DSIP "193.136.138.142" // Fora do Técnico
// #define STANDARD_DSIP "192.168.1.1" // No LT5
#define STANDARD_DSPORT "59000" //Change port number
#define UPD_TIMEOUT 5
#define TCP_TIMEOUT 5
#define TCP_PTP_TIMEOUT 1

struct User {
    string UID;
    string password;
    string peerport;
    int login_state = 0;
};

bool only_digits(const char str[]);
bool only_alnum(const char str[]);
bool is_file(string filename);
void argument_handler(int argc, char* argv[], string *peerport, string *DSIP, string *DSport);
bool read_file(string& filename, char* Fdata, ssize_t size);
bool write_file(string& filename, string& Fdata);
bool writeTCP(int fd, char* mensage);
bool readTCP(int fd, char* buffer);

#endif
