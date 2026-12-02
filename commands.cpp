#include "commands.hpp"
#include "aux.hpp"
#include <sys/socket.h>
#include <cstring>
#include <string>
#include <iostream>
#include <algorithm>
#include <sstream>
#include <iostream>
#include <filesystem>
#include <unistd.h>
#include <optional>
#include <fstream>
#include <cerrno>

using namespace std;

bool login(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string extra;
    char buffer[128], message[32], status[10];
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (user->login_state) {
        cerr << "Erro: Já tem a sessão iniciada!\n";
        return false;
    }
    if (!(iss >> user->UID >> user->password)) {
        cerr << "Erro: Não intruduziu todos os parametros necessários!" << endl;
        return false;
    } 
    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    } 
    if (user->UID.length() != 6 || !only_digits(user->UID.c_str())) {
        cerr << "Erro: UID inválido!" << endl;
        return false;
    } 
    if (user->password.length() != 8 || !only_alnum(user->password.c_str())) {
        cerr << "Erro: password inválida!" << endl;
        return false;
    } 
    snprintf(message, sizeof(message), "LIN %s %s %s\n", user->UID.c_str(), user->password.c_str(), user->peerport.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de login!" << endl;
        return false;
    } 
    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return false;
    }
    
    sscanf(buffer, "RLI %s", status);
    if (!strcmp(status, "OK")) {
        cout << "Login bem sucedido!\n";
        user->login_state = 1;
    }
    else if (!strcmp(status, "NOK")) cout << "Password errada!\n";
    else if (!strcmp(status, "REG")) {
        cout << "Utilizador registado e login bem sucedido!\n";
        user->login_state = 1;
    }
    else if (!strcmp(status, "ERR")) cout << "Erro: Sintaxe da messagem está errado\n";
    return true;
}

bool unregisterUser(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string extra;
    char buffer[128], message[32], status[10];
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!\n";
        return false;
    } 
    if (user->login_state == 0) { // Verificação de utilizador sem sessão iniciada antes ou depois de enviar o comando?
        cerr << "Erro: Não tem sessão iniciada!\n";  //POIS YA COM O ERR NLG NÃO FAZ MUITO SENTIDO
        return false;
    } 
    snprintf(message, sizeof(message), "UNR %s %s\n", user->UID.c_str(), user->password.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de unregister!" << endl;
        return false;
    }
    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    // COMPARAR SE O ENDEREÇO QUE ENVIOU É O MESMO QUE ESTÁ A RECEBER
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return false;
    }

    sscanf(buffer, "RUR %s", status);
    if (!strcmp(status, "OK")) {
        cout << "Unregister bem sucedido!\n";
        user->login_state = 0; // ACHO QUE TEMOS QUE METER ISTO
    }
    else if (!strcmp(status, "NOK")) cout << "Utilizador não tem sessão iniciada!\n";
    else if (!strcmp(status, "UNR")) cout << "Utilizador não está registado!\n";
    else if (!strcmp(status, "WRP")) cout << "Password incorreta!\n";
    else if (!strcmp(status, "ERR")) cout << "Erro: Sintaxe da messagem está errada\n";
    return true;
}

bool logout(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string extra;
    char buffer[128], message[32], status[10];
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    } 
    if (user->login_state == 0) { // Verificação de utilizador sem sessão iniciada antes ou depois de enviar o comando?
        cerr << "Erro: Não tem sessão iniciada!\n";  //POIS YA COM O ERR NLG NÃO FAZ MUITO SENTIDO
        return false;
    } 

    snprintf(message, sizeof(message), "LOU %s %s\n", user->UID.c_str(), user->password.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de unregister!" << endl;
        return false;
    }

    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    // COMPARAR SE O ENDEREÇO QUE ENVIOU É O MESMO QUE ESTÁ A RECEBER
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        user->login_state = 0;
        return false;
    }

    sscanf(buffer, "RLO %s", status);
    if (!strcmp(status, "OK")) {
        cout << "Logout bem sucedido!\n";
        user->login_state = 0;
    }
    else if(!strcmp(status, "NLG")) {
        cout << "Utilizador não tem sessão iniciada!\n";
        user->login_state = 0;
    } 
    else if (!strcmp(status, "UNR")) {
        cout << "Utilizador não está registado!\n";
        user->login_state = 0;
    } 
    else if (!strcmp(status, "WRP")) cout << "Password incorreta!\n";
    else if (!strcmp(status, "ERR")) cout << "Erro: Sintaxe da messagem está errada\n";
    return true;
}

bool exitUser(istringstream& iss, User* user, int fd, struct addrinfo *res, struct addrinfo *res_tcp, struct addrinfo *res_tcp_server, int fd_server) {
    string extra;

    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    } 
    if (user->login_state == 1) {
        cout << "Execute logout primeiro!\n";
        return false;
    }
    freeaddrinfo(res);
    freeaddrinfo(res_tcp);
    freeaddrinfo(res_tcp_server);
    close(fd);
    close(fd_server);
    return true;
}

bool publishFile(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string filename, label, extra;
    char buffer[128], message[64], status[10]; //tive que aumentar o numero de char na message
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (!(iss >> filename >> label)) {
        cerr << "Erro: Não intruduziu todos os parametros necessários!" << endl;
        return false;
    } 
    
    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    }

    if (!user->login_state) {
        cerr << "Erro: Não tem sessão iniciada!\n";
        return false; 
    }

    if (!is_file(filename)) {return false;}

    if (!(filesystem::exists(filename))) {
        cerr << "Erro: File não existe!" << endl;
        return false;
    }

    if (label.length() < 1||  label.length() > 20) {
        cerr << "Erro: Label inválida!" << endl;
        return false;
    }
    for (int i = 0; i < label.length(); i++ ) {
        if (!isalnum(label[i]) && label[i] != '_' && label[i] != '-') {
            cerr << "Erro: Label inválida!" << endl;
            return false;
        }
    }

    snprintf(message, sizeof(message), "PUB %s %s %s %ju %s\n", user->UID.c_str(), user->password.c_str(), filename.c_str(), filesystem::file_size(filename), label.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de login!" << endl;
        return false;
    }
    
    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return false;
    }
    
    sscanf(buffer, "RPB %s", status);
    if (!strcmp(status, "OK")) {cout << "Operação bem sucedida!\n";}
    else if (!strcmp(status, "NLG")) cout << "Utilizador não tem sessão iniciada!\n";
    else if (!strcmp(status, "UNR")) cout << "Utilizador não registado!\n";
    else if (!strcmp(status, "WRP")) cout << "Password incorreta\n";
    else if (!strcmp(status, "NOK")) cout << "Ficheiro não pode ser publicado\n";
    else if (!strcmp(status, "ERR")) cout << "Erro de syntax no comando\n";
    return true;
}

bool removeFile(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string filename, label, extra;
    char buffer[128], message[64], status[10]; //tive que aumentar o numero de char na message
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (!(iss >> filename)) {
        cerr << "Erro: Não intruduziu todos os parametros necessários!" << endl;
        return false;
    } 
    
    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    } 

    if (!user->login_state) {
        cerr << "Erro: Não tem sessão iniciada!\n";
        return false;
    }

    if (!is_file(filename)) {return false;}
    
    snprintf(message, sizeof(message), "REM %s %s %s\n", user->UID.c_str(), user->password.c_str(), filename.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de login!" << endl;
        return false;
    }
    
    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return false;
    }
    
    sscanf(buffer, "RRM %s", status);
    if (!strcmp(status, "OK")) {cout << "Operação bem sucedida!\n";}
    else if (!strcmp(status, "NLG")) cout << "Utilizador não tem sessão iniciada!\n";
    else if (!strcmp(status, "UNR")) cout << "Utilizador não registado!\n";
    else if (!strcmp(status, "WRP")) cout << "Password incorreta\n";
    else if (!strcmp(status, "NOK")) cout << "Ficheiro não foi publicado\n";
    else if (!strcmp(status, "ERR")) cout << "Erro de syntax no comando\n";
    return true;
}

bool list(istringstream& iss, int fd, struct addrinfo *res) {
    string extra;
    ssize_t n;
    char buffer[5000], status[10], files[1024];
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!\n";
        return false;
    }

    char message[] = "LST\n";
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de unregister!" << endl;
        return false;
    }

    n = recvfrom(fd, buffer, 1024, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return false;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return false;
    }

    sscanf(buffer, "RLS %s", status);
    if (!strcmp(status, "OK")) {
        cout << "Ficheiros no DS:\n";
        istringstream iss(buffer);
        string ignore, filename;
        iss >> ignore >> ignore;
        while (1) {
            if (iss >> filename) cout << filename << endl;
            else break;
        }
    }
    else if (!strcmp(status, "NOK")) {
        cout << "Nenhum ficheiro publicado no DS.\n";
    }

    return true;
}

bool versions(istringstream& iss, struct addrinfo *res, int mode, string *UID_out) {
    string filename, extra, status, UID, Fsize, label, publication_time, availability, ign;
    ssize_t n, i;
    char message[64], buffer[1024];
    int fd;
    struct timeval timeout = {TIMEOUT, 0};

    if (!(iss >> filename)) {
        cerr << "Erro: Não introduziu o nome do ficheiro.\n";
        return false;
    }

    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!\n";
        return false;
    }

    if (mode) *UID_out = "-1";

    if (!is_file(filename)) {return false;}

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        cerr << "Erro: Criação de socket TCP não foi bem sucedida!" << endl;
        exit(-1);
    }

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1) {
        cerr << "Erro: Definição de timeout do socket TCP não foi bem sucedida!\n";
        close(fd);
        return false;
    }

    n = connect(fd, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível estabelecer ligação com o DS.\n";
        close(fd);
        return false;
    }

    snprintf(message, sizeof(message), "VRS %s\n", filename.c_str());
    if (!writeTCP(fd, message)) {
        cerr << "Where: Erro writeTCP\n";
        close(fd);
        return false;
    }

    if (!readTCP(fd, buffer, sizeof(buffer))) {
        cerr << "Where: Erro readTCP\n";
        close(fd);
        return false;
    }

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        close(fd);
        return false;
    }

    istringstream stream(buffer);
    stream >> ign >> status;
    if (status == "OK") {
        while (stream >> UID >> Fsize >> label >> publication_time >> availability) {
            if (!mode){
                cout << "UID: " << UID << " | File size: " << Fsize << " | Label: " << label << " | Publication Time: " << publication_time << " | Available: ";
                if (availability == "AVL") cout << "True\n";
                else if (availability == "NAV") cout << "False\n";
            } else {
                if (availability == "AVL") {
                    *UID_out = UID;
                    close(fd);
                    return true;
                }
            }
        }
    }
    else if (status == "NOK") cout << "Nenhum peer disponível para o ficheiro: " << filename << endl;
    else if (status == "ERR") cout << "Erro de sintax no comando enviado.\n";


    close(fd);
    return true;

}

Ip_port where(int fd, struct addrinfo *res, string filename) {
    string UID;
    char buffer[128], message[32], status[10];
    Ip_port ip_port;
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen;

    if (!is_file(filename)) return ip_port; // Verificar como fazer throw de exceptions, pode ser mais interessante

    istringstream filename_iss(filename);

    versions(filename_iss, res, 1, &UID);

    if (UID.length() != 6 || !only_digits(UID.c_str())) {
        cerr << "Erro: UID inválido!" << endl;
        return ip_port;
    } 

    snprintf(message, sizeof(message), "WHR %s %s \n", filename.c_str(), UID.c_str());

    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando where!" << endl;
        return ip_port;
    } 

    n = recvfrom(fd, buffer, 128, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return ip_port;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return ip_port;
    }

    sscanf(buffer, "RWH %s %s %s", status, ip_port.ip, ip_port.port);
    if (!strcmp(status, "OK")) {
        //cout << "Ficheiro disponível no ip e porta " << ip_port.ip << ":" << ip_port.port << endl; //Remover quando estiver tudo bem
        return ip_port;
    }
    else if (!strcmp(status, "NOK")) cout << "Ficheiro indisponível!\n";
    else if (!strcmp(status, "ERR")) cout << "Erro: Sintaxe da messagem está errado\n";
    return ip_port;
}

bool getFile(istringstream& iss, int fd_udp, struct addrinfo *res_udp) {
    string filename, extra, label, publication_time, availability, ign;
    ssize_t n, Fsize;
    struct addrinfo *res_tcp;
    char message[64], status[8], Fdata[10240];
    string buffer;
    int fd_tcp;
    struct timeval timeout = {TIMEOUT, 0};
    Ip_port ip_port;

    if (!(iss >> filename)) {
        cerr << "Erro: Não intruduziu todos os parametros necessários!" << endl;
        return false;
    } 
    
    if (iss >> extra) {
        cerr << "Erro: Introduziu parametros a mais!" << endl;
        return false;
    } 

    if (!is_file(filename)) {return false;}

    ip_port = where(fd_udp, res_udp, filename); // encontrar o UID dentro do where
    if (!strcmp(ip_port.ip, "-1") || !strcmp(ip_port.port, "-1")) {
        cerr << "Ficheiro não disponível\n";
        return false;
    }

    //Testar localmente
    socket_innit(TCP_CLIENT, &fd_tcp, timeout, &res_tcp, ip_port.port, ip_port.ip);

    //Teste local
    n = connect(fd_tcp, res_tcp->ai_addr, res_tcp->ai_addrlen);
    freeaddrinfo(res_tcp);
    if (n == -1) {
        perror("getFile: connect ao peer");
        close(fd_tcp);
        return false;
    }

    snprintf(message, sizeof(message), "GET %s\n", filename.c_str());
    if (!writeTCP(fd_tcp, message)) {
        close(fd_tcp);
        return false;
    }

    while (true) { 
        n = read(fd_tcp, Fdata, sizeof(Fdata));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            perror("getFile: leitura da resposta");
            close(fd_tcp);
            return false;
        }
        if (n == 0) break;

        buffer.append(Fdata, n);
        if (buffer.size() > MAX_FILE_SIZE + 64) {
            cerr << "Resposta do peer demasiado longa.\n";
            close(fd_tcp);
            return false;
        }
    }
    
    close(fd_tcp);
    if (sscanf(buffer.c_str(), "RGT %7s", status) != 1) {
        cerr << "Resposta do peer vazia ou inválida.\n";
        return false;
    }

    if (!strcmp(status, "OK")) {
        int offset = 0;
        if (sscanf(buffer.c_str(), "RGT OK %zd%n", &Fsize, &offset) != 1 ||
            Fsize < 0 || Fsize > MAX_FILE_SIZE) {
            cout << "Erro na passagem do comando enviado.\n";
            return false;
        }

        if (buffer.size() <= offset || buffer[offset] != ' ') {
            cout << "Erro na passagem do comando enviado.\n";
            return false;
        }
        size_t inicio = offset + 1;
        if (buffer.size() != inicio + Fsize + 1 || buffer.back() != '\n') {
            cout << "Erro na passagem do comando enviado.\n";
            return false;
        }

        if (!write_file(filename, buffer.data() + inicio, Fsize)) {
            cerr << "Erro ao guardar " << filename << endl;
            return false;
        }
        cout << "Ficheiro guardado: " << filename << " (" << Fsize << " bytes)" << endl;
        return true;
    }

    else if (!strcmp(status, "NOK")) cout << "Nenhum peer disponível para o ficheiro: " << filename << endl;
    else if (!strcmp(status, "ERR")) cout << "Erro de sintax no comando enviado.\n";

    else cerr << "Estado desconhecido na resposta do peer.\n";
    return false;
}

bool peer_to_peerTCP(int fd) {
    int new_fd, n;
    char buffer[64], filename[32], erro_msg[32];
    socklen_t addrlen;
    string message;
    ssize_t header_size, file_size;
    struct sockaddr_in addr;
    
    /*fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        cerr << "Erro: Criação de socket UDP não foi bem sucedida!" << endl;
        exit(-1);
    }

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1) {
        cerr << "Erro: Definição de timeout do socket TCP não foi bem sucedida!\n";
        close(fd);
        return false;
    }

    memset(&hints,0,sizeof hints); 
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_STREAM;
    hints.ai_flags=AI_PASSIVE;

    errcode = getaddrinfo(NULL, user->peerport.c_str(), &hints, &res);
    if(errcode!=0) {
        cerr << "Erro: errcode\n";
        exit(-1);
    }

    n = ::bind(fd, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: bind\n";
        exit(-1);
    }

    if (listen(fd, 5) == -1) {
        cerr << "Erro: listen\n";
        exit(-1);
    }*/

    cout << "\nPedido de peer para download iniciado.\n";

    addrlen = sizeof(addr);
    if ((new_fd = accept(fd, (struct sockaddr*) &addr, &addrlen)) == -1) {
        return false;
    }

    snprintf(erro_msg, sizeof(erro_msg), "RGT NOK\n");
    if (!readTCP(new_fd, buffer, sizeof(buffer))) {
        close(new_fd);
        return false;
    }

    if (sscanf(buffer, "GET %s\n", filename) != 1 || !is_file(string(filename))) {
        writeTCP(new_fd, erro_msg);
        close(new_fd);
        return false;
    }

    cout << "Ficheiro: " << filename << endl;


    if (!(filesystem::exists(filename))) {
        //cerr << "Erro: File não existe!" << endl; //Não vale a pena escrever no STDOUT se o erro foi do pedido TCP
        writeTCP(new_fd, erro_msg); // adicionar if para os erros
        close(new_fd);
        return false;
    }

    std::ifstream file(filename, std::ios::binary);
    file_size = filesystem::file_size(filename);
    if (file_size < 0 || file_size > MAX_FILE_SIZE) {
        writeTCP(new_fd, erro_msg);
        close(new_fd);
        return false;
    }

    message = "RGT OK " + to_string(file_size) + " ";
    header_size = message.size();
    message.resize(header_size + file_size);
    if (!file.read(message.data() + header_size, file_size)) { 
        writeTCP(new_fd, erro_msg);
        close(new_fd);
        return false;
    }
    message.push_back('\n');

    size_t sent = 0; 
    while (sent < message.size()) {
        n = write(new_fd, message.data() + sent, message.size() - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            perror("Erro escrita de ficheiro para peer\n");
        }
        sent += n;
    }
    close(new_fd);

    cout << "Transferencia do ficheiro \"" << filename << "\" concluida." << endl; //Não sei se isto é preciso. ALTERAR

    return sent == message.size();
}

void help() {
    cout << "Available commands:\n"
         << "  login <UID> <password>\n"
         << "  unregister\n"
         << "  logout\n"
         << "  exit\n"
         << "  publish <filename> <label>\n"
         << "  remove <filename>\n"
         << "  list\n"
         << "  versions <filename>\n"
         << "  help\n";
}
