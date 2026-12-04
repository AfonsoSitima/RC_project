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
    socklen_t addrlen = sizeof(addr);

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
    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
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
    socklen_t addrlen = sizeof(addr);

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
    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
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
    socklen_t addrlen = sizeof(addr);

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

    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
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

bool exitUser(istringstream& iss, User* user, int fd, struct addrinfo *res, struct addrinfo *res_tcp_server, int fd_server) {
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
    freeaddrinfo(res_tcp_server);
    close(fd);
    close(fd_server);
    return true;
}

bool publishFile(istringstream& iss, User* user, int fd, struct addrinfo *res) {
    string filename, label, extra;
    char buffer[128], message[128], status[10]; //tive que aumentar o numero de char na message
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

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

    std::error_code error;
    ssize_t file_size = filesystem::file_size(filename, error);
    if (error) {
        cerr << "Erro: Não foi possível obter o tamanho do ficheiro!" << endl;
        return false;
    }
    if (file_size > MAX_FILE_SIZE) {
        cerr << "Erro: O ficheiro excede o limite de " << MAX_FILE_SIZE << " bytes!" << endl;
        return false;
    }

    snprintf(message, sizeof(message), "PUB %s %s %s %ju %s\n", user->UID.c_str(), user->password.c_str(), filename.c_str(), file_size, label.c_str());
    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando de login!" << endl;
        return false;
    }
    
    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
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
    socklen_t addrlen = sizeof(addr);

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
    
    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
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
    char buffer[1500], status[10];
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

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

    n = recvfrom(fd, buffer, sizeof(buffer)-1, 0, (struct sockaddr*) &addr, &addrlen);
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

bool versions(istringstream& iss, Ip_port DS, int mode, string *UID_out) {
    string filename, extra, status, UID, Fsize, label, publication_time, availability, ign;
    ssize_t n;
    struct addrinfo *res;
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

    socket_innit(TCP_CLIENT, &fd, timeout, &res, DS.port.c_str(), DS.ip.c_str());

    n = connect(fd, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível estabelecer ligação com o DS.\n";
        freeaddrinfo(res);
        close(fd);
        return false;
    }

    snprintf(message, sizeof(message), "VRS %s\n", filename.c_str());
    if (!writeTCP(fd, message)) {
        cerr << "Erro: (Where) writeTCP\n";
        freeaddrinfo(res);
        close(fd);
        return false;
    }

    if (!readTCP(fd, buffer, sizeof(buffer))) {
        cerr << "Erro: Where readTCP\n";
        freeaddrinfo(res);
        close(fd);
        return false;
    }

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        freeaddrinfo(res);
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
                    freeaddrinfo(res);
                    close(fd);
                    return true;
                }
            }
        }
    }
    else if (status == "NOK") cout << "Nenhum peer disponível para o ficheiro: " << filename << endl;
    else if (status == "ERR") cout << "Erro de sintax no comando enviado.\n";

    freeaddrinfo(res);
    close(fd);
    return true;

}

Ip_port where(int fd, struct addrinfo *res, string filename, Ip_port DS) {
    string UID;
    char buffer[128], message[64], status[10], ip[16], port[8];
    Ip_port ip_port;
    ssize_t n;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

    if (!is_file(filename)) return ip_port; // Verificar como fazer throw de exceptions, pode ser mais interessante

    istringstream filename_iss(filename);

    versions(filename_iss, DS, 1, &UID);

    if (UID.length() != 6 || !only_digits(UID.c_str())) {
        cerr << "Erro: UID inválido!" << endl;
        return ip_port;
    } 

    snprintf(message, sizeof(message), "WHR %s %s\n", filename.c_str(), UID.c_str());

    n = sendto(fd, message, strlen(message), 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível enviar o comando where!" << endl;
        return ip_port;
    } 

    n = recvfrom(fd, buffer, sizeof(buffer) - 1, 0, (struct sockaddr*) &addr, &addrlen);
    if (n == -1) {
        cerr << "Erro: Não foi possível receber resposta do DS!" << endl;
        return ip_port;
    } 
    if (n >= 0) {buffer[n] = '\0';}

    if (!strcmp(buffer, "ERR")) {
        cerr << "Erro: Comunicação com o servidor não foi bem sucedida!\n";
        return ip_port;
    }

    sscanf(buffer, "RWH %s %s %s", status, ip, port);
    if (!strcmp(status, "OK")) {
        ip_port.ip = ip;
        ip_port.port = port;
        //cout << "Ficheiro disponível no ip e porta " << ip_port.ip << ":" << ip_port.port << endl; //Remover quando estiver tudo bem
        return ip_port;
    }
    else if (!strcmp(status, "NOK")) cout << "Ficheiro indisponível!\n";
    else if (!strcmp(status, "ERR")) cout << "Erro: Sintaxe da messagem está errado\n";
    return ip_port;
}

bool getFile(istringstream& iss, int fd_udp, struct addrinfo *res_udp, Ip_port DS) {
    string filename, extra, label, publication_time, availability, ign;
    ssize_t n, Fsize, total = 0;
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

    ip_port = where(fd_udp, res_udp, filename, DS); // encontrar o UID dentro do where
    if (!strcmp(ip_port.ip.c_str(), "-1") || !strcmp(ip_port.port.c_str(), "-1")) {
        cerr << "Ficheiro não disponível\n";
        return false;
    }

    socket_innit(TCP_CLIENT, &fd_tcp, timeout, &res_tcp, ip_port.port.c_str(), ip_port.ip.c_str());

    n = connect(fd_tcp, res_tcp->ai_addr, res_tcp->ai_addrlen);
    freeaddrinfo(res_tcp);
    if (n == -1) {
        perror("Erro: (getFile) connect ao peer");
        close(fd_tcp);
        return false;
    }

    snprintf(message, sizeof(message), "GET %s\n", filename.c_str());
    if (!writeTCP(fd_tcp, message)) {
        close(fd_tcp);
        return false;
    }

    while (true) {
        char c;
        n = read(fd_tcp, &c, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            perror("Erro: (getFile) leitura da resposta");
            close(fd_tcp);
            return false;
        }
        if (n == 0) break;

        buffer.push_back(c);
        if (c == '\n') break;

        if (c == ' ' && buffer.size() > 7 && buffer.compare(0, 7, "RGT OK ") == 0) {
            size_t k = 7;
            while (k < buffer.size() - 1 && buffer[k] >= '0' && buffer[k] <= '9') k++;
            if (k == buffer.size() - 1) break;
        }

        if (buffer.size() > 64) {
            cerr << "Erro: Resposta do peer demasiado longa.\n";
            close(fd_tcp);
            return false;
        }
    }

    if (buffer.size() > 7 && buffer.compare(0, 7, "RGT OK ") == 0 && buffer.back() == ' ') {
        int offset = 0;
        if (sscanf(buffer.c_str(), "RGT OK %zd%n", &Fsize, &offset) == 1 &&
            Fsize >= 0 && Fsize <= MAX_FILE_SIZE &&
            (size_t)offset + 1 == buffer.size() && buffer[offset] == ' ') {
            size_t remainder = (size_t)Fsize + 1;
            while (remainder > 0) {
                size_t chunk = remainder < sizeof(Fdata) ? remainder : sizeof(Fdata);
                n = read(fd_tcp, Fdata, chunk);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) {
                    perror("Erro: (getFile) leitura da resposta");
                    close(fd_tcp);
                    return false;
                }
                if (n == 0) break;
                buffer.append(Fdata, n);
                remainder -= n;
            }
        }
    }

    close(fd_tcp);
    if (sscanf(buffer.c_str(), "RGT %s", status) != 1) {
        cerr << "Erro: Resposta do peer vazia ou inválida.\n";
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

static bool send_file_peer(int new_fd) {
    ssize_t n;
    char buffer[64], filename[32], error_msg[32], syntax_msg[32];
    string message;
    ssize_t header_size, file_size;

    //cout << "\nPedido de peer para download iniciado.\n";

    snprintf(error_msg, sizeof(error_msg), "RGT NOK\n");
    snprintf(syntax_msg, sizeof(syntax_msg), "RGT ERR\n");
    if (!readTCP(new_fd, buffer, sizeof(buffer))) {
        writeTCP(new_fd, syntax_msg);
        close(new_fd);
        return false;
    }

    if (sscanf(buffer, "GET %31s", filename) != 1 || !is_file(string(filename))) {
        writeTCP(new_fd, syntax_msg);
        close(new_fd);
        return false;
    }

    //cout << "Ficheiro: " << filename << endl;


    if (!(filesystem::exists(filename))) {
        writeTCP(new_fd, error_msg); 
        close(new_fd);
        return false;
    }

    std::ifstream file(filename, std::ios::binary);
    file_size = filesystem::file_size(filename);
    if (file_size < 0 || file_size > MAX_FILE_SIZE) {
        writeTCP(new_fd, error_msg);
        close(new_fd);
        return false;
    }

    message = "RGT OK " + to_string(file_size) + " ";
    header_size = message.size();
    message.resize(header_size + file_size);
    if (!file.read(message.data() + header_size, file_size)) { 
        writeTCP(new_fd, error_msg);
        close(new_fd);
        return false;
    }
    message.push_back('\n');

    size_t sent = 0; 
    while (sent < message.size()) {
        n = write(new_fd, message.data() + sent, message.size() - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            perror("Erro: escrita de ficheiro para peer");
            close(new_fd);
            return false;
        }
        sent += n;
    }
    close(new_fd);

    cout << "Transferencia do ficheiro \"" << filename << "\" concluida." << endl; //Não sei se isto é preciso. ALTERAR
    cout << ">>> ";

    return sent == message.size();
}

bool peer_to_peerTCP(int fd_server, int fd_udp) { // Se for interrompido (EINTR), o filho tenta novamente
    int fd_peer = accept(fd_server, NULL, NULL);
    if (fd_peer == -1) return false;

    struct timeval timeout = {TIMEOUT, 0};
    if (setsockopt(fd_peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        setsockopt(fd_peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == -1) {
        perror("peer_to_peerTCP: timeout");
        close(fd_peer);
        return false;
    }

    pid_t child = fork();
    if (child == 0) {
        close(fd_server);
        close(fd_udp);
        _exit(send_file_peer(fd_peer) ? 0 : 1);
    }
    close(fd_peer);
    if (child == -1) {
        perror("fork");
        return false;
    }
    return true;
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
