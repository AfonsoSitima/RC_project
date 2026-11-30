#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netdb.h>
#include <cstring>
#include <string>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <signal.h>
#include <iostream>
#include <filesystem>
#include "aux.hpp"
#include "commands.hpp"

volatile sig_atomic_t sigint_received = 0;

void handle_sigint(int signo) {
    (void)signo;
    sigint_received = 1;
}

int main(int argc, char* argv[]) {
    struct User user;
    string DSIP;
    string DSport;
    int fd, errcode;
    struct addrinfo hints, *res, *res_tcp;
    string input, command;
    bool status;

    struct timeval timeout = {UPD_TIMEOUT, 0};

    struct sigaction sa;
    sa.sa_handler = handle_sigint;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) == -1) {
        cerr << "sigaction SIGINT\n";
        exit(-1);
    }

    signal(SIGPIPE, SIG_IGN);

    argument_handler(argc, argv, &user.peerport, &DSIP, &DSport);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1) {
        cerr << "Erro: Criação de socket UDP não foi bem sucedida!" << endl;
        exit(-1);
    }

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1) {
        cerr << "Erro: Definição de timeout do socket UDP não foi bem sucedida!\n";
        exit(-1);
    }

    memset(&hints,0,sizeof hints); 
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_DGRAM;

    errcode=getaddrinfo(DSIP.c_str(), DSport.c_str(), &hints, &res); 
    if(errcode!=0) {
        cerr << "Erro: errcode\n";
        exit(-1);
    }

    memset(&hints,0,sizeof hints); 
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_STREAM;

    errcode=getaddrinfo(DSIP.c_str(), DSport.c_str(), &hints, &res_tcp); 
    if(errcode!=0) {
        cerr << "Erro: errcode\n";
        exit(-1);
    }


    while (1) {
        cout << ">>> ";
        getline(cin, input);
        istringstream iss(input);
        if (sigint_received) {
            freeaddrinfo(res);
            freeaddrinfo(res_tcp);
            close(fd);
            cout << "Cliente fechado com sucesso!\n";
            exit(0);
        }
        iss >> command;
        if (command == "login") {
            login(iss, &user, fd, res);
        } 
        else if (command == "unregister") {
            unregisterUser(iss, &user, fd, res);
        } 
        else if (command == "logout") {
            logout(iss, &user, fd, res);
        } 
        else if (command == "exit") {
            if (exitUser(iss, &user, fd, res, res_tcp)) break;
        }
        else if (command == "publish") {
            publishFile(iss, &user, fd, res);
        }
        else if (command == "remove") {
            removeFile(iss, &user, fd, res);
        }
        else if (command == "list") {
            list(iss, fd, res);
        }
        else if (command == "versions") {
            versions(iss, res_tcp);
        }
        else if (command == "get") {
            getFile(iss, fd, res);
        }
        else { help(); }
    }
}
