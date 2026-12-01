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
#include <sys/select.h>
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
    int fd, errcode, fd_tcp_server, out_fds, max_fd;
    struct addrinfo hints, *res, *res_tcp, *res_tcp_server;
    string input, command;
    fd_set inputs, testfds;

    struct timeval timeout = {TIMEOUT, 0};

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

    socket_innit(UDP_CLIENT, &fd, timeout, &res, DSport.c_str(), DSIP.c_str());

    socket_innit(TCP_SERVER, &fd_tcp_server, timeout, &res_tcp_server, user.peerport.c_str(), NULL); //Não estou a conseguir criar socket tcp
    
    if (listen(fd_tcp_server, 5) == -1) {       // Põe o servidor TCP à escuta
        cerr << "Erro: listen\n";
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

    max_fd = max(STDIN_FILENO, fd_tcp_server) + 1;

    FD_ZERO(&inputs);
    FD_SET(STDIN_FILENO, &inputs);
    FD_SET(fd_tcp_server, &inputs);

    while (1) {
        testfds = inputs;

        cout << ">>> " << flush;
        
        out_fds=select(max_fd, &testfds, (fd_set *)NULL, (fd_set *)NULL, NULL);

        if (sigint_received) {
                freeaddrinfo(res);
                freeaddrinfo(res_tcp);
                freeaddrinfo(res_tcp_server);
                close(fd);
                close(fd_tcp_server);
                cout << "Cliente fechado com sucesso!\n";
                exit(0);
            }

        if (out_fds == -1) {
            cerr << "Erro: select()\n";
            exit(-1);
        }

        if (out_fds == 0) continue;

        if (FD_ISSET(STDIN_FILENO, &testfds)) {
            getline(cin, input);
            istringstream iss(input);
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
                if (exitUser(iss, &user, fd, res, res_tcp, res_tcp_server, fd_tcp_server)) break;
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
            else help(); 
        } else if (FD_ISSET(fd_tcp_server, &testfds)) {
            peer_to_peerTCP(&user, fd_tcp_server, res_tcp_server);
        }
    }
}
