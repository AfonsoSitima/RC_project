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
    Ip_port DS;
    int fd, fd_tcp_server, out_fds, max_fd;
    struct addrinfo *res, *res_tcp_server;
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
    signal(SIGCHLD, SIG_IGN); // Recolhe automaticamente os filhos das transferências.

    argument_handler(argc, argv, &user.peerport, &DS);

    socket_innit(UDP_CLIENT, &fd, timeout, &res, DS.port.c_str(), DS.ip.c_str());

    socket_innit(TCP_SERVER, &fd_tcp_server, timeout, &res_tcp_server, user.peerport.c_str(), NULL);

    max_fd = max(STDIN_FILENO, fd_tcp_server) + 1;

    FD_ZERO(&inputs);
    FD_SET(STDIN_FILENO, &inputs);
    FD_SET(fd_tcp_server, &inputs);

     cout << ">>> " << flush;

    while (1) {
        testfds = inputs;

        out_fds=select(max_fd, &testfds, (fd_set *)NULL, (fd_set *)NULL, NULL);

        if (sigint_received) {
                freeaddrinfo(res);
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
                if (exitUser(iss, &user, fd, res, res_tcp_server, fd_tcp_server)) break;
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
                versions(iss, DS);
            }
            else if (command == "get") {
                getFile(iss, fd, res, DS);
            }
            else help(); 
            cout << ">>> " << flush;
        } else if (FD_ISSET(fd_tcp_server, &testfds)) {
            peer_to_peerTCP(fd_tcp_server, fd);
        }
    }
}
