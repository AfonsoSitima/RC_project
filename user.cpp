#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <string>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <vector>
#include <utility>
#include <signal.h>
#include <sys/select.h>
#include "aux.hpp"
#include "commands.hpp"

volatile sig_atomic_t sigint_received = 0;

void handle_sigint(int signo) {
    (void)signo;
    sigint_received = 1;
}

namespace {

const size_t GET_LINE_MAX = 64;
bool prompt_open = false;

void leave_prompt() {
    if (!prompt_open) return;
    cout << '\n';
    prompt_open = false;
}

struct Transfer {
    int fd;
    string request;
    bool sending = false;
    string response;
    size_t sent = 0;
    string filename;
};

bool set_nonblocking(int sock) {
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags == -1) return false;
    return fcntl(sock, F_SETFL, flags | O_NONBLOCK) != -1;
}

void discard_unread(int fd) {
    char buffer[256];
    while (1) {
        ssize_t n = read(fd, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
    }
}

void close_transfer(Transfer& transfer, fd_set& inputs, fd_set& outputs) {
    discard_unread(transfer.fd);
    FD_CLR(transfer.fd, &inputs);
    FD_CLR(transfer.fd, &outputs);
    close(transfer.fd);
}

void close_transfers(vector<Transfer>& transfers) {
    for (Transfer& transfer : transfers) close(transfer.fd);
    transfers.clear();
}

int highest_fd(int fd_tcp_server, const vector<Transfer>& transfers) {
    int top = max(STDIN_FILENO, fd_tcp_server);
    for (const Transfer& transfer : transfers) top = max(top, transfer.fd);
    return top + 1;
}

void start_response(Transfer& transfer, string response, fd_set& inputs, fd_set& outputs) {
    transfer.request.clear();
    transfer.response = std::move(response);
    transfer.sent = 0;
    transfer.sending = true;
    FD_CLR(transfer.fd, &inputs);
    FD_SET(transfer.fd, &outputs);
}

int accept_peer(int fd_tcp_server, vector<Transfer>& transfers, fd_set& inputs) {
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);
    int new_fd = accept(fd_tcp_server, (struct sockaddr*)&addr, &addrlen);
    if (new_fd == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -1;
        perror("accept");
        return -1;
    }
    if (new_fd >= FD_SETSIZE || !set_nonblocking(new_fd)) {
        cerr << "Erro: não foi possível aceitar a ligação.\n";
        close(new_fd);
        return -1;
    }

    Transfer transfer;
    transfer.fd = new_fd;
    transfers.push_back(std::move(transfer));
    FD_SET(new_fd, &inputs);
    cout << "\nPedido de peer para download iniciado.\n";
    prompt_open = false;
    return new_fd;
}

void read_request(Transfer& transfer, fd_set& inputs, fd_set& outputs) {
    if (transfer.request.size() >= GET_LINE_MAX) {
        leave_prompt();
        cerr << "Linha TCP demasiado longa.\n";
        start_response(transfer, "RGT ERR\n", inputs, outputs);
        return;
    }

    char buffer[GET_LINE_MAX];
    ssize_t n = read(transfer.fd, buffer, GET_LINE_MAX - transfer.request.size());
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n < 0) {
        leave_prompt();
        perror("readTCP");
        start_response(transfer, "RGT ERR\n", inputs, outputs);
        return;
    }
    if (n == 0) {
        leave_prompt();
        cerr << "Ligação fechada antes do fim da linha.\n";
        start_response(transfer, "RGT ERR\n", inputs, outputs);
        return;
    }

    transfer.request.append(buffer, n);
    size_t newline = transfer.request.find('\n');
    if (newline == string::npos) {
        if (transfer.request.size() >= GET_LINE_MAX) {
            leave_prompt();
            cerr << "Linha TCP demasiado longa.\n";
            start_response(transfer, "RGT ERR\n", inputs, outputs);
        }
        return;
    }

    leave_prompt();
    string line = transfer.request.substr(0, newline);
    string filename;
    string response = build_get_response(line, filename);
    transfer.filename = std::move(filename);
    start_response(transfer, std::move(response), inputs, outputs);
}

bool write_response(Transfer& transfer) {
    ssize_t n = write(transfer.fd,
                      transfer.response.data() + transfer.sent,
                      transfer.response.size() - transfer.sent);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
    if (n <= 0) {
        if (n < 0) {
            leave_prompt();
            perror("Erro escrita de ficheiro para peer");
        }
        return false;
    }

    transfer.sent += static_cast<size_t>(n);
    if (transfer.sent < transfer.response.size()) return true;

    if (!transfer.filename.empty()) {
        leave_prompt();
        cout << "Transferencia do ficheiro \"" << transfer.filename << "\" concluida." << endl;
    }
    return false;
}

}

int main(int argc, char* argv[]) {
    struct User user;
    Ip_port DS;
    int fd, fd_tcp_server, out_fds, max_fd;
    struct addrinfo *res, *res_tcp_server;
    string input, command;
    fd_set inputs, outputs, read_fds, write_fds;
    vector<Transfer> transfers;
    bool show_prompt = true;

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

    argument_handler(argc, argv, &user.peerport, &DS);

    socket_innit(UDP_CLIENT, &fd, timeout, &res, DS.port.c_str(), DS.ip.c_str());

    socket_innit(TCP_SERVER, &fd_tcp_server, timeout, &res_tcp_server, user.peerport.c_str(), NULL);
    if (!set_nonblocking(fd_tcp_server)) {
        cerr << "Erro: fcntl\n";
        exit(-1);
    }

    max_fd = highest_fd(fd_tcp_server, transfers);

    FD_ZERO(&inputs);
    FD_ZERO(&outputs);
    FD_SET(STDIN_FILENO, &inputs);
    FD_SET(fd_tcp_server, &inputs);

    while (1) {
        read_fds = inputs;
        write_fds = outputs;

        if (show_prompt) {
            cout << ">>> " << flush;
            show_prompt = false;
            prompt_open = true;
        }

        out_fds = select(max_fd, &read_fds, &write_fds, (fd_set *)NULL, NULL);

        if (sigint_received) {
            close_transfers(transfers);
            freeaddrinfo(res);
            freeaddrinfo(res_tcp_server);
            close(fd);
            close(fd_tcp_server);
            leave_prompt();
            cout << "Cliente fechado com sucesso!\n";
            exit(0);
        }

        if (out_fds == -1) {
            if (errno == EINTR) continue;
            cerr << "Erro: select()\n";
            exit(-1);
        }

        if (out_fds == 0) continue;

        int accepted = -1;
        if (FD_ISSET(fd_tcp_server, &read_fds)) {
            accepted = accept_peer(fd_tcp_server, transfers, inputs);
            if (accepted != -1) {
                max_fd = highest_fd(fd_tcp_server, transfers);
                show_prompt = true;
            }
        }

        for (size_t i = 0; i < transfers.size(); ) {
            Transfer& transfer = transfers[i];
            if (transfer.fd == accepted) {
                i++;
                continue;
            }

            bool was_sending = transfer.sending;
            if (!was_sending && FD_ISSET(transfer.fd, &read_fds))
                read_request(transfer, inputs, outputs);
            if (was_sending && FD_ISSET(transfer.fd, &write_fds)) {
                if (!write_response(transfer)) {
                    close_transfer(transfer, inputs, outputs);
                    transfers.erase(transfers.begin() + i);
                    max_fd = highest_fd(fd_tcp_server, transfers);
                    if (!prompt_open) show_prompt = true;
                    continue;
                }
            }
            i++;
        }

        if (FD_ISSET(STDIN_FILENO, &read_fds)) {
            prompt_open = false;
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
                if (exitUser(iss, &user, fd, res, res_tcp_server, fd_tcp_server)) {
                    close_transfers(transfers);
                    break;
                }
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
            show_prompt = true;
        }
    }
}
