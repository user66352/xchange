// implementation of xchange daemon (xcd)
// Todo:
// - quota for receive folder

#include <list>
#include <mutex>
#include <csignal>
#include <fstream>
#include <iostream>
#include <filesystem>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define SERVER

#include "xcd.hpp"
#include "help.hpp"

#define seconds(x) std::chrono::seconds(x)

typedef std::list<ConnectionManager *> ConnManagerList_t;
std::mutex ListLock;
ConnManagerList_t ConnectionManagerList;

std::jthread mainLoop_4;
std::jthread mainLoop_6;

std::atomic<bool> stop{false};

void cleanUp();


void sigint_handler(int s)
{
    stop.store(true);
    stop.notify_all();
}

uint16_t getPort(std::string port_str)
{
    int error = 0;
    uint64_t port = 0;

    try
    {
        port = std::stoul(port_str);
    }
    catch(const std::invalid_argument &e)
    {
        *global_info.stderrStream << "std::invalid_argument::" << e.what() << std::endl;
        *global_info.stderrStream << "Port -p must be a number." << std::endl;
        error = 1;
    }
    catch(const std::out_of_range &e)
    {
        *global_info.stderrStream << "std::out_of_range::" << e.what() << std::endl;
        error = 1;
    }
    if(port > MAX_PORT_NBR)
    {
        *global_info.stderrStream << "Port can not be greater than 65535." << std::endl;
        error = 1;
    }

    if(error)
    {
        cleanUp();
        exit(1);
    }

    return static_cast<uint16_t>(port);
}

void printHelp()
{
    std::cout << xcd_help_text << std::endl;
}

void printVersion()
{
    std::cout << "xchange server\n";
    std::cout << "version: " << program_version_str << std::endl;
}

bool isArgValid(int argc, int i) { 
    return !(i >= argc);
}

int parseArgs(int argc, char* argv[], Parameter &params)
{
    if(argc == 1) {
        *global_info.stderrStream << "Missing arguments." << std::endl;
        return 1;
    }

    std::string tmp_str = "";
    for(int i = 1; i < argc; i++)
    {
        tmp_str = argv[i];

        if( tmp_str == "-i4" )
        {
            i++;
            params.ipv4_str = argv[i];
            continue;
        }

        if( tmp_str == "-i6" )
        {
            i++;
            params.ipv6_str = argv[i];
            continue;
        }

        if( tmp_str == "--print-new-id" )
        {
            params.PrintNewID = true;
            break;
        }

        if( tmp_str == "-p" )
        {
            i++;
            std::string port_str = argv[i];
            params.port = getPort(port_str);
            continue;
        }

        if( tmp_str == "-o" )
        {
            i++;
            params.outDir = argv[i];
            continue;
        }

        if( tmp_str == "-m" )
        {
            i++;
            params.msgOutFile = argv[i];
            continue;
        }

        if( tmp_str == "-e" )
        {
            i++;
            params.logFile = argv[i];
            continue;
        }

        if( tmp_str == "--wl-encryption" )
        {
            i++;
            params.encryptionWhiteList = argv[i];
            continue;
        }

        if( tmp_str == "--wl-protocol" )
        {
            i++;
            params.protocolWhitelist = argv[i];
            continue;
        }

        if( tmp_str == "-k" || tmp_str == "--key")
        {
            i++;
            if(isArgValid(argc, i))
                params.chacha20KeyFile = argv[i];
            else goto argMissing;
            continue;
        }

        if( tmp_str == "-h" || tmp_str == "--help" )
        {
            params.help = true;
            break;
        }

        if( tmp_str == "-v" )
        {
            params.version = true;
            break;
        }

        *global_info.stderrStream << "Unknown argument: " << tmp_str << std::endl;
        return 1;
    }

    return 0;

    argMissing:

    *global_info.stderrStream << "Missing option at: " << tmp_str << std::endl;
    return 1;
}

// check if arguments are coherent/allowed
int checkArgsPlausibility(Parameter &params, int argc)
{
    int err_state = 0;
    
    if(params.PrintNewID)
    {
        if(argc > 2) {
            *global_info.stderrStream << "When requesting a new server identity no other parameter will be considered." << std::endl;
            err_state = 1;
        } else
            return 0;
    }

    if(!err_state && params.msgOutFile.size() == 0 && params.outDir.size() == 0)
    {
        *global_info.stderrStream << "Either option -o or -m must be set. xchange will not print files and messages to stdout." << std::endl;
        err_state = 1;
    }

    if(!err_state && !params.chacha20KeyFile.empty())
    {
        std::filesystem::file_status s = std::filesystem::status(params.chacha20KeyFile);
        if(!std::filesystem::is_regular_file(s)) {
            *global_info.stderrStream << "Provided symmetric key does not exist." << std::endl;
            err_state = 1;
        }
    }

    return err_state;
}

// started as a separat thread to continuously clear out finished connection threads
void CleanUpConnManagerList(std::stop_token st) {

    for(;;) {
        {   // scope required to give the std::lock_guard a limited lifetime
            std::lock_guard<std::mutex> lock(ListLock);

            for(auto &cm : ConnectionManagerList) {
                if(cm->isDone()) {
                    delete cm;
                    cm = nullptr;
                }
            }
            ConnectionManagerList.remove(nullptr);
        }
        if(st.stop_requested() && ConnectionManagerList.empty()) break;
        std::this_thread::sleep_for(seconds(1));
    }
}

int ActiveConnections() {
    std::lock_guard<std::mutex> lock(ListLock);

    int connectionCount = 0;
    for(auto &cm : ConnectionManagerList) if(!cm->isDone()) connectionCount++;

    return connectionCount;
}

void mainLoop(std::stop_token st, int serverSocket, Parameter params)
{
    int clientSocket;
    bool serve = true;
    ProgramState state = STATE_WAIT_FOR_CONNECTION;

    while(serve)
    {
        switch (state)
        {
            case STATE_WAIT_FOR_CONNECTION:
            {
                clientSocket = 0;
                clientSocket = accept(serverSocket, nullptr, nullptr);

                if(st.stop_requested()) state = STATE_STOP_SERVER;
                else if((ActiveConnections() >= MAX_CONNECTED_CLIENTS) && clientSocket > 0) {
                    close(clientSocket);
                } else if(clientSocket > 0) {
                    state = STATE_START_CONN_MANAGER;
                }
                else {
                    *global_info.stderrStream << "mainLoop::Error receiving incoming connection." << std::endl;
                }
                break;
            }

            case STATE_START_CONN_MANAGER:
            {
                #ifdef DEBUG
                std::cout << "DEBUG::xcd.cpp::mainLoop::clientSocket: " << (int) clientSocket << std::endl;
                #endif

                // add a new connection manager thread
                std::lock_guard<std::mutex> lock(ListLock);
                ConnectionManagerList.push_back(new ConnectionManager(clientSocket, params));

                state = STATE_WAIT_FOR_CONNECTION;
                break;
            }

            case STATE_STOP_SERVER:
                serve = false;
                break;

            default:
                break;
        }
    }
}

void cleanUp()
{
    close(global_info.serverSocket);

    // close log files
    if(global_info.stdoutStream != &std::cout)
        dynamic_cast<std::ofstream&>(*global_info.stdoutStream).close();
    if(global_info.stderrStream != &std::cerr)
        dynamic_cast<std::ofstream&>(*global_info.stderrStream).close();
}

int main(int argc, char* argv[])
{
    Parameter params;

    // ignore SIGPIPE in case writing/write() to broken socket
    signal(SIGPIPE, SIG_IGN);

    // setup CTRL+C handling
    signal(SIGINT, sigint_handler);

    int argError = parseArgs(argc, argv, params);
    if(argError) {
        std::cerr << "Exit due to argument error." << std::endl;
        cleanUp();
        return 1;
    }

    // help
    if(params.help)
    {
        printHelp();
        return 0;
    }

    // version
    if(params.version)
    {
        printVersion();
        return(0);
    }

    int args_err = checkArgsPlausibility(params, argc);
    if(args_err) return 1;

    if(params.PrintNewID)
    {
        tool::PrintNewID();
        return 0;
    }

    // prepare security whitelist
    if(!params.encryptionWhiteList.empty())
    {
        std::vector<std::string> ewlist = tool::splitString(params.encryptionWhiteList, ',');
        if(!ewlist.empty()) {
            params.allowedEncryptionVec.clear();
            for(std::string svstr: ewlist ) {
                if(selectionToSecVersionMap.find(svstr) != selectionToSecVersionMap.end())
                    params.allowedEncryptionVec.push_back(selectionToSecVersionMap[svstr]);
                else {
                    *global_info.stderrStream << "Unknown encryption method: " << svstr << std::endl;
                    cleanUp();
                    return(1);
                }
            }
        }
    }

    // prepare protocol whitelist
    if(!params.protocolWhitelist.empty())
    {
        std::vector<std::string> pwlist = tool::splitString(params.protocolWhitelist, ',');
        if(!pwlist.empty()) {
            params.allowedProtocolVec.clear();
            for( std::string pvstr:pwlist ) {
                if(selectionToProtocolVersionMap.find(pvstr) != selectionToProtocolVersionMap.end())
                    params.allowedProtocolVec.push_back(selectionToProtocolVersionMap[pvstr]);
                else {
                    *global_info.stderrStream << "Unknown protocol version: " << pvstr << std::endl;
                    cleanUp();
                    return(1);
                }
            }
        }
    }

    // defining streams
    std::ofstream out_stream;
    if(params.msgOutFile.size() > 0)
    {
        out_stream.open(params.msgOutFile, std::ofstream::app);
        global_info.stdoutStream = &out_stream;
    }

    std::ofstream err_stream;
    if(params.logFile.size() > 0)
    {
        err_stream.open(params.logFile, std::ofstream::app);
        global_info.stderrStream = &err_stream;
    }

    // setup sockets
    const char *ipv4 = nullptr;
    const char *ipv6 = nullptr;

    if(!params.ipv4_str.empty()) ipv4 = params.ipv4_str.c_str();
    if(!params.ipv6_str.empty()) ipv6 = params.ipv6_str.c_str();

    Sockets sockets;
    if(sio::xcd_create_sockets(ipv4, ipv6, params.port, sockets)) {
        *global_info.stderrStream << "Error creating server socket." << std::endl;
        cleanUp();
        return(1);
    }

    if(sockets.ipv4_socket > 0) mainLoop_4 = std::jthread{mainLoop, sockets.ipv4_socket, params};
    if(sockets.ipv6_socket > 0) mainLoop_6 = std::jthread{mainLoop, sockets.ipv6_socket, params};

    std::jthread ListCleanUpWorker(CleanUpConnManagerList);

    // waiting for SIGINT to shutdown
    stop.wait(false);

    *global_info.stderrStream << "\rReceived SIGINT, xcd terminating..." << std::endl;

    if(sockets.ipv4_socket > 0) mainLoop_4.request_stop();
    if(sockets.ipv6_socket > 0) mainLoop_6.request_stop();
    ListCleanUpWorker.request_stop();

    *global_info.stderrStream << "Waiting for open connections/threads to close..." << std::endl;

    while(ActiveConnections()) std::this_thread::sleep_for(seconds(1));

    if(sockets.ipv4_socket > 0) shutdown(sockets.ipv4_socket, SHUT_RDWR);
    if(sockets.ipv6_socket > 0) shutdown(sockets.ipv6_socket, SHUT_RDWR);

    cleanUp();

    ListCleanUpWorker.join();

    *global_info.stderrStream << "Done" << std::endl;

    return 0;
}