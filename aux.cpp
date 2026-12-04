#include "aux.hpp"
#include <cstring>
#include <string>
#include <iostream>
#include <fstream>
#include <unistd.h>
#include <sys/socket.h>
#include <netdb.h>
#include <algorithm>

using namespace std;

bool only_digits(const char str[]) {
    if (str[0] == '\0') return false;

    size_t len = strlen(str);

    return all_of(str, str + len, [](unsigned char c) {return isdigit(c);});
}

bool only_alnum(const char str[]) {
    if (str[0] == '\0') return false;

    size_t len = strlen(str);

    return all_of(str, str + len, [](unsigned char c) {return isalnum(c);});
}

void argument_handler(int argc, char* argv[], string *peerport, Ip_port *DS) {
    for(int i = 1; i < argc; i += 2) {
        if (!strcmp(argv[i], "-m")) {
            if (!only_digits(argv[i+1]) || atoi(argv[i+1]) < 1 || atoi(argv[i+1]) > 65535) {
                cerr << "Erro: peerport inválido " << argv[i+1] << endl;
                exit(-1);
            }
            *peerport = argv[i+1];
        }
        else if (!strcmp(argv[i], "-n")) { 
            DS->ip = argv[i+1]; // Não sei se é preciso fazer verificação aqui
        }
        else if (!strcmp(argv[i], "-p")) { 
            DS->port = argv[i+1]; // Não sei se é preciso fazer verificação aqui
        }
    }

    if (*peerport == "") {
        cerr << "Erro: Não foi fornecido peerport!" << endl;
        exit(-1);
    }
    if (DS->ip == "-1") DS->ip = STANDARD_DSIP;
    if (DS->port == "-1") DS->port = STANDARD_DSPORT;
}

bool is_file(string filename) {
    if (filename.length() < 1 || filename.length() > 24) {
        cerr << "Erro: Tamanho do nome do ficheiro inválido!" << endl;
        return false;
    }

    ssize_t dot = filename.find('.');
    if (dot == string::npos){
        cerr << "Erro: Filename inválido!" << endl;
        return false;
    }

    if (dot != filename.find_last_of('.') || dot == 0) {
        cerr << "Erro: Filename inválido!" << endl;
        return false;
    }

    if (filename.length() != dot + 4) {
        cerr << "Erro: Filename inválido!" << endl;
        return false;
    }

    for (int i = 0; i < filename.length(); i++ ) {
        if (dot < i && !isalnum(filename[i])) {
            cerr << "Erro: Filename inválido!" << endl;
            return false;
        }
        else if (!isalnum(filename[i]) && filename[i] != '_' && filename[i] != '-' && filename[i] != '.') {
            cerr << "Erro: Filename inválido!" << endl;
            return false;
        }
    }
    return true;
}

bool read_file(string& filename, char* Fdata, ssize_t size) {
    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        cerr << "Não foi possível abrir o ficheiro\n";
        return false;
    }

    ssize_t file_size = filesystem::file_size(filename);

    if (file_size > size) {
        cerr << "O ficheiro é maior do que o buffer\n";
        return false;
    }

    if (!file.read(Fdata, file_size)) {
        cerr << "Não foi possível ler o ficheiro completo\n";
        return false;
    }

    return true;
}

bool write_file(string& filename, char* Fdata, ssize_t Fsize) {
    ofstream file(filename, std::ios::binary);
    if (!file) {
        return false;
    }
    
    file.write(Fdata, Fsize);
    file.close();
    return !file.fail();
}

bool writeTCP(int fd, char* message) {
    char *ptr = message;
    ssize_t n;
    while (*ptr) {
        n = write(fd, ptr, strlen(ptr));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            perror("writeTCP");
            return false;
        }
        ptr += n;
    }

    return true;

}

/*
bool readTCP(int fd, char* buffer, size_t capacity) {        // Esta versão só funcionou porque o server cortava a ligação
    char *ptr = buffer;
    ssize_t i;
    do {
        i = read(fd, ptr, capacity);
        if (i == -1) {
            cerr << "Erro: Não foi possível receber resposta do DS.\n";
            close(fd);
            return false;
        }
        ptr += i;
        if (i == 0) {
            *ptr = '\0';
            break;
        }
    } while (*ptr != '\n' && *ptr != '\0');

    return true;

}
*/

bool readTCP(int fd, char* buffer, size_t capacity) {
    size_t used = 0;
    while (used < capacity) {
        ssize_t n = read(fd, buffer + used, capacity - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            perror("Erro: readTCP");
            return false;
        }
        if (n == 0) {
            cerr << "Erro: Ligação fechada antes do fim da linha.\n";
            return false;
        }
        char* end = static_cast<char*>(memchr(buffer + used, '\n', n));
        if (end) {
            *end = '\0';
            return true;
        }
        used += n;
    }
    cerr << "Erro: Linha TCP demasiado longa.\n";
    return false;
}

void socket_innit(int mode, int* fd, struct timeval timeout, struct addrinfo** res, const char* port, const char* ip) {
    struct addrinfo hints;
    int errcode;
    ssize_t n;

    int type = (mode == UDP_CLIENT) ? SOCK_DGRAM : SOCK_STREAM;
    int server = (mode == TCP_SERVER) ? 1 : 0;
     
    *fd = socket(AF_INET, type, 0);

    if (*fd == -1) {
        cerr << "Erro: Criação de socket não foi bem sucedida!" << endl;
        return;
    }   

    if (setsockopt(*fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1 || 
        setsockopt(*fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1) {
        cerr << "Erro: Definição de timeout do socket UDP não foi bem sucedida!\n";
        exit(-1);
    }

    memset(&hints,0,sizeof hints); 
    hints.ai_family=AF_INET;
    hints.ai_socktype=type;
    if (server) hints.ai_flags=AI_PASSIVE;

    errcode=getaddrinfo(ip, port, &hints, res); 
    if(errcode!=0) {
        cerr << "Erro: errcode\n";
        exit(-1);
    }

    if (server) {
        n = ::bind(*fd, (*res)->ai_addr, (*res)->ai_addrlen);
        if(n == -1) {
            cerr << "Erro: bind\n";
            exit(-1);
        }

        if (listen(*fd, 5) == -1) {
            cerr << "Erro: listen\n";
            exit(-1);
        }
    }
}

