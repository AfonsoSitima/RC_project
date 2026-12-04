## RC_Project

Turno RCL05

Grupo 77
    
    Afonso Sítima - 114018

    Tiago Jesus — 114676

Organização dos ficheiros:
    
    user.cpp — contém o main e usa select() para atender o terminal e os pedidos dos peers.
    
    commands.cpp — implementa os comandos, a consulta ao DS e as transferências entre peers.
    
    commands.hpp — declara as funções implementadas em commands.cpp.
    
    aux.cpp — valida argumentos, configura sockets e trata da leitura e escrita de dados.
    
    aux.hpp — define as estruturas e constantes do programa e declara as funções implementadas em aux.cpp.
    
    Makefile — compila o projeto e gera o executável user.
    
    README.md — reúne as instruções para compilar e usar o programa.


Compilar:
    
    make


Correr:
    
    ./user -m <peerport> -n <DSIP> -p <DSport>.


Comandos:
    
    login <UID> <password> — iniciar sessão
    
    logout — terminar sessão
    
    unregister — apagar o registo do utilizador
    
    publish <ficheiro> <label> — publicar um ficheiro local
    
    remove <ficheiro> — retirar a publicação
    
    list — listar os ficheiros publicados
    
    versions <ficheiro> — ver quem publicou o ficheiro e quais os peers disponíveis
    
    get <ficheiro> — descarregar o ficheiro para a pasta atual
    
    help — ver a ajuda
    
    exit — sair do programa depois de terminar sessão

Como funciona o where:

    Ao fazer get <filename>, o programa chama where() automaticamente. Primeiro, consulta o DS por TCP com VRS <filename> (versions) e escolhe o primeiro peer disponível. Depois, envia WHR <filename> <UID> ao DS por UDP para obter o IP e a porta desse peer. O cliente usa esse endereço para pedir o ficheiro diretamente ao peer por TCP.
