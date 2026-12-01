#ifndef AUX_HPP
#define AUX_HPP

#include <cstring>
#include <iostream>
#include <filesystem>
#include <unistd.h>

using namespace std;

#define STANDARD_DSIP "193.136.138.142" // Fora do Técnico
// #define STANDARD_DSIP "192.168.1.1" // No LT5
#define STANDARD_DSPORT "59000" //Change port number
#define TIMEOUT 5
#define TCP_PTP_TIMEOUT 1
#define UDP_CLIENT 0
#define TCP_CLIENT 1
#define TCP_SERVER 2
#define MAX_FILE_SIZE 10485760 // 10MB

struct User {
    string UID;
    string password;
    string peerport;
    int login_state = 0;
};

struct Ip_port {
    char ip[16] = {"-1"};
    char port[6] = {"-1"};
};

bool only_digits(const char str[]);
bool only_alnum(const char str[]);
void argument_handler(int argc, char* argv[], string *peerport, string *DSIP, string *DSport);
bool is_file(string filename);
bool read_file(string& filename, char* Fdata, ssize_t size);
bool write_file(string& filename, char* Fdata, ssize_t Fsize);
bool writeTCP(int fd, char* message);
bool readTCP(int fd, char* buffer, size_t capacity);
void socket_innit(int mode, int* fd, struct timeval timeout, struct addrinfo** res, const char* port, const char* ip = nullptr);

#endif
