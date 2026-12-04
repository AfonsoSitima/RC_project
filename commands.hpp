#ifndef COMMANDS_HPP
#define COMMANDS_HPP

#include "aux.hpp"
#include <netdb.h>
#include <string>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <iostream>
#include <filesystem>
#include <optional>

using namespace std;

bool login(istringstream& iss, User* user, int fd, struct addrinfo *res);
bool unregisterUser(istringstream& iss, User* user, int fd, struct addrinfo *res);
bool logout(istringstream& iss, User* user, int fd, struct addrinfo *res);
bool exitUser(istringstream& iss, User* user, int fd, struct addrinfo *res, struct addrinfo *res_tcp_server, int fd_server);
bool publishFile(istringstream& iss, User* user, int fd, struct addrinfo *res);
bool removeFile(istringstream& iss, User* user, int fd, struct addrinfo *res);
bool list(istringstream& iss, int fd, struct addrinfo *res);
bool versions(istringstream& iss, Ip_port DS, int mode = 0, string *UID_out = nullptr);
Ip_port where(int fd, struct addrinfo *res, string filename, Ip_port DS);
bool getFile(istringstream& iss, int fd, struct addrinfo *res, Ip_port DS);
string build_get_response(const string& line, string& filename);
void help();

#endif
