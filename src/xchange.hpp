// xchange is developed based on libcrypto++ version 8.9.0

#ifndef XCHANGE_HPP
#define XCHANGE_HPP

#include <map>
#include <ctime>
#include <vector>
#include <string>
#include <chrono>
#include <thread>
#include <cstring>
#include <sstream>
#include <cstdint>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>

#include <cryptopp/xed25519.h>
#include <cryptopp/osrng.h>
#include <cryptopp/base64.h>
#include <cryptopp/filters.h>

std::string program_version_str = "0.2.5";

/* memory size macros */
#define  B(x)  (x)
#define KB(x) ((x) << 10)
#define MB(x) ((x) << 20)
#define GB(x) ((x) << 30)

typedef uint8_t byte;
typedef uint16_t chksum_t;

struct Sockets {
    int ipv4_socket;
    int ipv6_socket;
};

enum IP_VER : uint8_t
{
    IPV_NONE,
    IPV_4,
    IPV_6
};

enum ACK_ERROR_CODE : uint32_t
{
    ACK_OK,
    ACK_GENERAL_ERR
};

enum FLAGS : uint8_t
{
    FLAG_DATA_FRAME = 0x01,
    FLAG_NEW_TRANSMISSION = 0x02,
    FLAG_END_OF_TRANSMISSION = 0x04,
    FLAG_BINARY_TRANSMISSION = 0x08,
    FLAG_ACK_FRAME = 0x16,
    FLAG_ENCRYPTED = 0x32,
    FLAG_KEY_DATA = 0x64
};

enum DATA_TYPE
{
    TYPE_NONE,
    TYPE_TXT,
    TYPE_BIN
};

// valid values for PV: PV > PV_NONE || PV < PV_LAST
enum PROTOCOL_VERSION : uint8_t
{
    PV_NONE,
    PV_X25519,              // unauthenticated public key exchange
    PV_PSK_X25519,          // authenticated public key exchange with symmetric pre-shared key
    PV_KPK_X25519,          // key exchange with public key provided localy/from file (requires persistent key pair on client/server)
    PV_LAST
};

std::vector<PROTOCOL_VERSION> PROTOCOL_VERSION_VEC =
{
    PV_X25519,          // unauthenticated key exchange with forward secrecy
    PV_PSK_X25519,      // key xchange with pre-shared key authentication, forward secrecy
    PV_KPK_X25519       // key exchange with known public keys (client knows server public key), not yet implemented
};

// encodes the encryption method used for the protocol in CTRL_FRAME
enum SECURITY_VERSION : uint8_t
{
    SV_NONE,
    SV_CHACHA20,
    SV_XCHACHA20POLY,
    SV_AES_GCM,
    SV_TWO_HMAC,
    SV_LAST
};

std::vector<SECURITY_VERSION> SECURITY_VERSION_VEC =
{
    SV_CHACHA20,
    SV_XCHACHA20POLY,
    SV_AES_GCM,
    SV_TWO_HMAC
};

std::map<std::string, SECURITY_VERSION> selectionToSecVersionMap = { {"cha", SV_CHACHA20}, {"xch", SV_XCHACHA20POLY}, {"aes", SV_AES_GCM}, {"two", SV_TWO_HMAC} };

// uaut: unauthenticated key exchange
// apsk: authenticated key exchange with pre-shared-key
// kpk:  authenticated key exchange with known public key
std::map<std::string, PROTOCOL_VERSION> selectionToProtocolVersionMap = { {"uaut", PV_X25519}, {"apsk", PV_PSK_X25519}, {"kpk", PV_KPK_X25519} };

//-------------------------------------------------
//------------ FRAME DEFINITIONS BEGIN ------------
//-------------------------------------------------
// all frame structs are packed to make sure they are correctly serialized and de-serialized when written or read from/to buffer via memcpy
// might need a dedicated serialize/deserialize function for compatibility between different architectures / to guarantee correct reconstruction from buffer

struct __attribute__((__packed__)) CTRL_FRAME
{
    PROTOCOL_VERSION pv = PV_NONE;
    SECURITY_VERSION sv = SV_NONE;
    uint8_t flags = 0x00;
    uint8_t transmission_id = 0x00;     // arbitrary number that MUST be the same for all packets belonging to the same stream
};

struct __attribute__((__packed__)) DATA_FRAME_HEADER
{
    uint32_t order_nbr = 0x00;          // order of packet within the stream
    chksum_t chksum = 0x00;             // checksum of data payload
    uint16_t data_size = 0x00;          // count of data bytes within this packet
    uint8_t flags = 0x00;
    uint8_t transmission_id = 0x00;     // same as ctrl_frame transmission_id, identifies a data_frame belonging to a specific stream
};

struct __attribute__((__packed__)) ACK_FRAME
{
    const char ack[4] = {'A', 'C', 'K', '\0'};
    ACK_ERROR_CODE error = ACK_GENERAL_ERR;
};

//-----------------------------------------------
//------------ FRAME DEFINITIONS END ------------
//-----------------------------------------------


struct XCD_GLOBAL_INFO
{
    std::ostream *stdoutStream = &std::cout;    // &std::cout; path to where received messages or files printed
    std::ostream *stderrStream = &std::cerr;    // &std::cerr
    std::string outDir = "";
    uint64_t maxFileLength = 0;
    uint64_t downloadFolderQuota = 0;
    int serverSocket = 0;
    bool filesToStdout = false;                 // if true received files redirected to stdoutStream
} global_info;

PROTOCOL_VERSION PV_DEFAULT = PV_X25519;        // default protocol version to use in case version was not specified by user (default is plain text)
SECURITY_VERSION SV_DEFAULT = SV_CHACHA20;

const int EOT = -2;                 // END-OF-TRANSMISSION

const int BUCKETS_PER_SEC = 5;      // buckets per sec for bandwidth control
const int TCP_MSS_NORMAL = 1460;    // typical default tcp mss
const int TCP_MSS_JUMBO = 8960;     // at mtu 9000
const int DEFAULT_PORT = 9009;
const int MAX_PORT_NBR = 65535;
const int MSS = TCP_MSS_NORMAL;

const int MAX_RESEND = 15;
const int MAX_SEND_RETRY_ON_ERR = 3;
const int MAX_READ_RETRY_ON_ERR = 3;
const int THREAD_PAUSE_TIME_MS = 50;

const int ACK_FRAME_SIZE = sizeof(ACK_FRAME);
const int CTRL_FRAME_SIZE = sizeof(CTRL_FRAME);
const int DATA_FRAME_HEADER_SIZE = sizeof(DATA_FRAME_HEADER);

const int MAX_IV_SIZE  = 24;                                                     // iv length of XChaCha, set fixed to prevent variable length array warnings
const int MAX_KEY_SIZE = 32;
const int REKEY_COUNT  = 0x10000;                                                // frame counter after which a rekey starts

const int CLIENT_ID_SIZE = 12;
const int MAX_DATA_FRAME_SIZE = MSS;                                            // max bytes send at once as one; considered a frame (meta data/header + user data)
const int MAX_DATA_BLOCK_SIZE = MAX_DATA_FRAME_SIZE - DATA_FRAME_HEADER_SIZE;   // fit data frame to non-jumbo tcp frame , max user data bytes per frame

const int MAX_FILENAME_LENGTH = 128;
const int MAX_CONNECTED_CLIENTS = 10;

//----------------------------------------
//------------ TIMING OPTIONS ------------
//----------------------------------------

const time_t SOCKET_RCVTIMEO_SEC = 5;
const time_t SOCKET_SNDTIMEO_SEC = 5;
const int64_t XCD_CONFIRM_WAIT_MICROS = 5 * 1000000; // 5 sec


//-----------------------------------------------------
//------------ HELPER AND SHARED FUNCTIONS ------------
//-----------------------------------------------------

namespace tool
{

    // reads key_length byte from file to buffer
    // returns 0 on success, 1 on failure
    int readBinaryKey(std::string keyFile, void *buffer, int key_length)
    {
        std::filesystem::path filePath = keyFile;
        std::filesystem::path absolute_path = std::filesystem::absolute(filePath);

        std::ifstream is(absolute_path, std::ifstream::binary);

        if(!is.is_open()) return 1;

        is.read(static_cast<char *>(buffer), key_length);

        int return_val = is.gcount() != key_length;

        is.close();

        return return_val;
    }

    // splits a list of values inside a string based of the given delimiter
    // returns a vector of substrings
    std::vector<std::string> splitString(std::string line, char delimiter)
    {
        std::string                   token;
        std::stringstream             ss(line);
        std::vector<std::string>      tmpVec;

        while(std::getline(ss, token, delimiter)) {
            tmpVec.emplace_back(token);
        }

        return tmpVec;
    }

    // takes a pointer to a buffer, returns a hex string of buffer values
    // upperLower controls the case [u:upper, l:lower]
    // returns a string of hex values coresponding to the bytes from buffer
    std::string byteToHex(void *buffer, int length, char upperLower)
    {
        std::string res;
        char val;
        byte mask = 0x0f, low, high;

        char *lookup_table;
        char lookup_table_upper[] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };
        char lookup_table_lower[] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };

        if(upperLower == 'l') lookup_table = lookup_table_lower;
        if(upperLower == 'u') lookup_table = lookup_table_upper;

        byte *byte_arr = static_cast<byte *>(buffer);

        for(int i = 0; i < length; i++)
        {
            val = byte_arr[i];
            low = val & mask;
            val >>= 4;
            high = val & mask;
            res.push_back(lookup_table[high]);
            res.push_back(lookup_table[low]);
        }

        return res;
    }

    // buffer size assumed at least as string.size() / 2
    // return amount of bytes converted
    int hexToByte(std::string hexString, void *buffer)
    {
        int byte_counter = 0;
        int length = hexString.size();
        char low, high;
        char *byte_arr = static_cast<char *>(buffer);

        for(int i = 0; i < length; i += 2)
        {
            // convert high nibbl
            if(hexString[i] < ':')
            {
                high = hexString[i] - '0';
            }
            else
            {
                high = hexString[i] - 'W';
            }

            // convert low nibble
            int j = i + 1;
            if(hexString[j] < ':')
            {
                low = hexString[j] - '0';
            }
            else
            {
                low = hexString[j] - 'W';
            }

            byte_arr[byte_counter] = high;
            byte_arr[byte_counter] <<= 4;
            byte_arr[byte_counter] += low;

            byte_counter++;
        }

        return byte_counter;
    }

    uint32_t ip_from_str(const std::string &ip_str)
    {
        uint32_t ip = 0x0;
        std::string token = "";
        std::stringstream ss(ip_str);

        int test_value = 0;
        uint8_t pos = 0;
        while(getline(ss, token, '.'))
        {
            test_value = std::stoul(token);
            if(test_value > 255)
            {
                #ifdef CLIENT
                std::cerr << "Error parsing IPv4 address: " << ip_str << std::endl;
                #endif

                #ifdef SERVER
                *global_info.stderrStream << "Error parsing IPv4 address: " << ip_str << std::endl;
                #endif

                exit(1);
            }
            else pos = test_value;
            ip <<= 8;
            ip |= pos;
        }
        return ip;
    }

    std::string filename_from_path(const char *path)
    {
        std::string filename = "";
        std::string token = "";
        std::vector<std::string> tokens;
        std::stringstream ss(path);

        while(getline(ss, token, '/')) tokens.push_back(token);
        
        return tokens.back();
    }

    std::string current_time_string()
    {
        const size_t buffer_size = 80;
        char buffer[buffer_size];

        std::time_t now = std::time(NULL);
        std::tm *ltm = std::localtime(&now);
        std::strftime(buffer, buffer_size, "%Y-%m-%d_%H:%M:%S", ltm);

        return std::string(buffer);
    }

    // parse kK or mM from bandwidth string
    // returns bandwidth in byte or -1 on parsing error
    int64_t ParseBandwidth(std::string bwstr)
    {
        char last = bwstr.at(bwstr.size() - 1);

        if(last >= 'A' && last <= 'z')
            bwstr.resize(bwstr.size() - 1);

        try {
            if(last == 'k' || last == 'K') {
                return std::stol(bwstr) * 1000;
            } else if(last == 'm' || last == 'M') {
                return std::stol(bwstr) * 1000000;
            } else
                return std::stol(bwstr);
        } catch (std::invalid_argument const& ex) {
            // std::cout << ex.what() << std::endl;
        } catch (std::out_of_range const& ex) {
            // std::cout << ex.what() << std::endl;
        }

        return -1;
    }

    uint8_t bufferChkSum(void *buffer, int size)
    {
        uint8_t *bPointer = reinterpret_cast<uint8_t *>(buffer);
        
        uint32_t sum = 0;
        for(int i = 0; i < size; i++) sum += bPointer[i];

        uint8_t chk_sum = sum % 255;

        return chk_sum;
    }

    // create fletcher16 chksum of data_buffer
    chksum_t fletcher16(void *buffer, size_t len) {
        uint32_t c0, c1;
        size_t blocklen;

        uint8_t *data = reinterpret_cast<uint8_t *>(buffer);
        
        for (c0 = c1 = 0; len > 0; ) {
            blocklen = len;
            if (blocklen > 5802) {
                blocklen = 5802;
            }
            len -= blocklen;
            do {
                c0 = c0 + *data++;
                c1 = c1 + c0;
            } while (--blocklen);
            c0 = c0 % 255;
            c1 = c1 % 255;
    }
    return (c1 << 8 | c0);
    }

    // pause thread for THREAD_PAUSE_TIME_MS
    void pauseThread()
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(THREAD_PAUSE_TIME_MS));
    }

    // sleeps for the given amount of µs
    void sleep(int64_t microSec)
    {
        std::this_thread::sleep_for(std::chrono::microseconds(microSec));
    }

    std::string BinToB64(CryptoPP::byte *block, size_t length)
    {
        std::string encoded;
        CryptoPP::StringSource(block, length, true,
            new CryptoPP::Base64Encoder(
                new CryptoPP::StringSink(encoded),
                false
            )
        );
        return encoded;
    }

    void PrintNewID()
    {
        CryptoPP::x25519 keyx;
        CryptoPP::AutoSeededRandomPool rng;

        CryptoPP::byte newPublicKey[CryptoPP::x25519::PUBLIC_KEYLENGTH];
        CryptoPP::byte newPrivateKey[CryptoPP::x25519::PUBLIC_KEYLENGTH];

        keyx.GenerateKeyPair(rng, newPrivateKey, newPublicKey);
        std::string public_key_b64  = BinToB64(newPublicKey, CryptoPP::x25519::PUBLIC_KEYLENGTH);
        std::string private_key_b64 = BinToB64(newPrivateKey, CryptoPP::x25519::PUBLIC_KEYLENGTH);

        #ifdef CLIENT
        CryptoPP::byte clientID[CLIENT_ID_SIZE];
        rng.GenerateBlock(clientID, CLIENT_ID_SIZE);
        std::string client_id_str = tool::byteToHex(clientID, CLIENT_ID_SIZE, 'l');
        std::cout << "#UID PUBLIC-KEY PRIVATE-KEY\n";
        std::cout << client_id_str << " " << public_key_b64 << " " << private_key_b64 << std::endl;
        #endif

        #ifdef SERVER
        std::cout << "#PUBLIC-KEY PRIVATE-KEY\n";
        std::cout << public_key_b64 << " " << private_key_b64 << std::endl;
        #endif
    }

    IP_VER detect_ip_ver(const char *ipstr)
    {
        IP_VER ipver = IPV_NONE;

        auto countSubstr = [] (const char *haystack, const char *needle) {
            int count = 0;
            const char *substr = haystack;
            while((substr = strstr(substr, needle)))
            {
                substr++;
                count++;
            }
            return count;
        };

        if(strstr(ipstr, ".")) {
            int count = countSubstr(ipstr, ".");
            if(count == 3) ipver = IPV_4;
        }

        if(strstr(ipstr, ":")) {
            int count = countSubstr(ipstr, ":");
            if(count >= 2 && count <= 7) ipver = IPV_6;
        }

        return ipver;
    }
}

namespace sio
{
    #ifdef SERVER
    // open server sockets for given IPs
    // if none is provided ipv4 socket will be created listening on INADDR_ANY
    // return 0 on success, 1 on error
    int xcd_create_sockets(const char *ipv4, const char *ipv6, int port, Sockets &res) {

        int fd4 = 0;
        int fd6 = 0;
        bool any_v4 = false;
        res = { .ipv4_socket = -1, .ipv6_socket = -1 };

        if(ipv4 == nullptr && ipv6 == nullptr) any_v4 = true;

        // IPv4 socket
        if (ipv4 != nullptr || any_v4) {
            int fd4 = socket(AF_INET, SOCK_STREAM, 0);
            if(fd4 < 0){
                *global_info.stderrStream << "Error creating server IPv4 socket." << std::endl;
                goto error;
            }

            int opt = 1;
            setsockopt(fd4, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

            struct sockaddr_in addr4;
            std::memset(&addr4, 0, sizeof(sockaddr_in));
            addr4.sin_family = AF_INET;
            addr4.sin_port = htons(port);

            if (any_v4) {
                addr4.sin_addr.s_addr = htonl(INADDR_ANY);
            } else {
                if (!inet_pton(AF_INET, ipv4, &addr4.sin_addr)) {
                    *global_info.stderrStream << "Invalid ipv4 address: " << ipv4 << std::endl;
                    goto error;
                }
            }

            if(bind(fd4, (struct sockaddr *)&addr4, sizeof(addr4))) {
                *global_info.stderrStream << "Error biding IPv4 socket." << std::endl;
                goto error;   
            }

            if(listen(fd4, MAX_CONNECTED_CLIENTS)) {
                *global_info.stderrStream << "Error setting up server IPv4 socket to listen at port: " << port << std::endl;
                goto error;
            }
            res.ipv4_socket = fd4;
        }

        // IPv6 socket
        if (ipv6 != nullptr) {
            int fd6 = socket(AF_INET6, SOCK_STREAM, 0);
            if (fd6 < 0) {
                *global_info.stderrStream << "Error creating server IPv6 socket." << std::endl;
                goto error;
            }

            int opt = 1;
            setsockopt(fd6, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
            setsockopt(fd6, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));

            struct sockaddr_in6 addr6;
            std::memset(&addr6, 0, sizeof(sockaddr_in6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port = htons(port);

            if (!inet_pton(AF_INET6, ipv6, &addr6.sin6_addr)) {
                *global_info.stderrStream << "Invalid IPv6 address: " << ipv6 << std::endl;
                goto error;
            }
            
            if(bind(fd6, (struct sockaddr *)&addr6, sizeof(addr6))) {
                *global_info.stderrStream << "Error binding IPv6 socket." << std::endl;
                goto error;
            }

            if(listen(fd6, MAX_CONNECTED_CLIENTS)) {
                *global_info.stderrStream << "Error setting up server IPv6 socket to listen at port: " << port << std::endl;
                goto error;
            }
            res.ipv6_socket = fd6;
        }

        return 0;

    error:
        if(fd4 > -1) close(fd4);
        if(fd6 > -1) close(fd6);
        return 1;
    }
    #endif

    #ifdef CLIENT
    // connect to given server ip/port
    // return client socket or -1 on error
    int xcc_connect_socket(const std::string &ipv4, const std::string &ipv6, uint16_t port) {

        if(!ipv4.empty() && !ipv6.empty()) {
            std::cerr << "Too many ip parmeter." << std::endl;
            return -1;
        }

        int connErr = 0;
        int clientSocket = -1;
        size_t sockaddrSize = 0;
        struct sockaddr *serverAddress = nullptr;

        if(ipv4.size() > 0)
        {
            sockaddr_in addr4;
            std::memset(&addr4, 0, sizeof(addr4));
            addr4.sin_family = AF_INET;
            addr4.sin_port   = htons(port);
            if(inet_pton(AF_INET, ipv4.c_str(), &addr4.sin_addr) == 0) {
                std::cerr << "Not a valid IPv4 address." << std::endl;
                return -1;
            }
            clientSocket  = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            serverAddress = reinterpret_cast<struct sockaddr*>(&addr4);
            sockaddrSize  = sizeof(addr4);
        }

        if(ipv6.size() > 0)
        {
            sockaddr_in6 addr6;
            std::memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port   = htons(port);
            if(inet_pton(AF_INET6, ipv6.c_str(), &addr6.sin6_addr) == 0) {
                std::cerr << "Not a valid IPv6 address." << std::endl;
                return -1;
            }
            clientSocket  = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
            serverAddress = reinterpret_cast<struct sockaddr*>(&addr6);
            sockaddrSize  = sizeof(addr6);
        }

        connErr = connect(clientSocket, serverAddress, sockaddrSize);
        if(connErr == -1)
        {
            std::cerr << "Connect to server failed." << std::endl;
            close(clientSocket);
            return -1;
        }

        //set socket timeout
        struct timeval timeout;
        timeout.tv_sec = SOCKET_RCVTIMEO_SEC;
        timeout.tv_usec = 0;
        int sock_opt_err = setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        if(sock_opt_err)
        {
            std::cerr << "Could not set socket timeout.\n"<< std::endl;
        }

        return clientSocket;
    }
    #endif

    int getWriteSocketQueueSize(int sock)
    {
        int total_queue_size = 0;
        socklen_t optlen = sizeof(total_queue_size);

        // get total allocated send buffer size
        if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, &total_queue_size, &optlen) < 0) {
            perror("getsockopt SO_SNDBUF failed");
            return -1;
        }

        int usable_buffer_size = total_queue_size / 2;

        //return total_queue_size;
        return usable_buffer_size;
    }

    // returns 0 on success and -1 on failure
    int write_to_socket(int sock, void *buff, size_t bufferSize)
    {
        // cast buffer into write accepted type
        const char *buffer = const_cast<const char *>(static_cast<char *>(buff));

        // determine the socket queue length
        size_t socket_queue_length = getWriteSocketQueueSize(sock);
        if(socket_queue_length < 0)
        {
            std::cerr << "write_to_socket error" << std::endl;
            int err = errno;
            const char *errName = strerrorname_np(err);
            const char *errDesc = strerrordesc_np(err);

            #ifdef CLIENT
            std::cerr << "\nwrite_to_socket::ERROR::Error at getting queue length (" << errName << ")\n";
            std::cerr << "write_to_socket::ERROR::" << errDesc << std::endl;
            #endif

            #ifdef SERVER
            *global_info.stderrStream << "\nwrite_to_socket::ERROR::Error at getting queue length (" << errName << ")\n";
            *global_info.stderrStream << "write_to_socket::ERROR::" << errDesc << std::endl;
            #endif

            return -1;
        }

        // max count of bytes to send at once
        int write_at_once = 0;
        if(bufferSize > socket_queue_length)
            write_at_once = socket_queue_length;
        else
            write_at_once = bufferSize;

        bool active = true;
        int retry_count_err = 0;
        int resend_count = 0;
        int ret_val = 0;
        int bytes_sent = 0;
        int bytes_to_send = 0;
        int bytes_remaining = bufferSize;
        while(active)
        {
            if(retry_count_err > MAX_SEND_RETRY_ON_ERR)
            {
                #ifdef CLIENT
                std::cerr << "write_to_socket::ERROR::maximum retry_on_err count exceeded" << std::endl;
                #endif

                #ifdef SERVER
                *global_info.stderrStream << "write_to_socket::ERROR::maximum retry_on_err count exceeded" << std::endl;
                #endif

                return -1;
            }

            if(resend_count > MAX_RESEND)
            {
                #ifdef CLIENT
                std::cerr << "write_to_socket::ERROR::maximum resend attempts exceeded" << std::endl;
                #endif

                #ifdef SERVER
                *global_info.stderrStream << "write_to_socket::ERROR::maximum resend attempts exceeded" << std::endl;
                #endif

                return -1;
            }

            if(bytes_remaining >= write_at_once)
                bytes_to_send = write_at_once;
            else
                bytes_to_send = bytes_remaining;

            ret_val = write(sock, &buffer[bytes_sent], bytes_to_send);
            if(ret_val < 0)
            {
                int err = errno;
                const char *errName = strerrorname_np(err);
                const char *errDesc = strerrordesc_np(err);

                #ifdef CLIENT
                std::cerr << "\nwrite_to_socket::ERROR::write returned with error: " << errName << "\n";
                std::cerr << "write_to_socket::ERROR::" << errDesc << std::endl;
                #endif

                #ifdef SERVER
                *global_info.stderrStream << "\nwrite_to_socket::ERROR::write returned with error: " << errName << "\n";
                *global_info.stderrStream << "write_to_socket::ERROR::" << errDesc << std::endl;
                #endif

                if(err == EAGAIN || err == EWOULDBLOCK || err == EINTR)
                {
                    tool::pauseThread();
                    retry_count_err++;

                    #ifdef CLIENT
                    std::cerr << "write_to_socket::WARNING::retry_on_err count: " << retry_count_err << std::endl;
                    #endif

                    #ifdef SERVER
                    *global_info.stderrStream << "write_to_socket::WARNING::retry_on_err count: " << retry_count_err << std::endl;
                    #endif

                    continue;
                }
                return -1;
            }
            else if(ret_val > 0)
            {
                bytes_sent += ret_val;
                bytes_remaining -= ret_val;
                if(ret_val < bytes_to_send) tool::pauseThread();
            }
            
            if(bytes_remaining == 0) active = false;

            resend_count++;
        }
        return 0;
    }

    // TODO: review retry value
    // returns 0 on success and -1 on error
    int read_from_socket(int sock, void *buff, size_t bufferSize, int flags)
    {
        int ret_value = 0;
        int retry_counter = (1000 / THREAD_PAUSE_TIME_MS) * SOCKET_RCVTIMEO_SEC;    // recv retries timeout
        size_t remaining_bytes = bufferSize;
        size_t received_bytes = 0;

        char *BufferPointer = static_cast<char *>(buff);

        while(remaining_bytes > 0)
        {
            ret_value = recv(sock, &BufferPointer[received_bytes], remaining_bytes, flags);
            if(ret_value < 0)
            {
                int err = errno;
                if((err == EAGAIN) || (err == EWOULDBLOCK) || (err == EINTR))
                {
                    retry_counter++;
                    if(retry_counter > MAX_READ_RETRY_ON_ERR)
                    {
                        const char *errName = strerrorname_np(err);
                        const char *errDesc = strerrordesc_np(err);

                        int bytesAv = 0;
                        ioctl(sock, FIONREAD, bytesAv);

                        #ifdef SERVER
                        *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::ERROR::Read retry exceeded: (" << errName << ")\n";
                        *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::ERROR::" << errDesc << std::endl;
                        *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::INFO:: Bytes available in sock: " << bytesAv << std::endl;
                        #endif

                        #ifdef CLIENT
                        std::cerr << "sio::read_from_socket::ERROR::Read retry exceeded: (" << errName << ")\n";
                        std::cerr << "sio::read_from_socket::ERROR::" << errDesc << std::endl;
                        #endif

                        return -1;
                    }
                    tool::pauseThread();
                }
                else
                {
                    const char *errName = strerrorname_np(err);
                    const char *errDesc = strerrordesc_np(err);

                    #ifdef SERVER
                    int bytesAv = 0;
                    ioctl(sock, FIONREAD, bytesAv);
                    *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::ERROR::Error reading from socket: (" << errName << ")\n";
                    *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::ERROR::" << errDesc << std::endl;
                    *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::INFO:: Bytes available in sock: " << bytesAv << std::endl;
                    #endif

                    #ifdef CLIENT
                    std::cerr << "sio::read_from_socket::ERROR::Error reading from socket: (" << errName << ")\n";
                    std::cerr << "sio::read_from_socket::ERROR::" << errDesc << std::endl;
                    #endif

                    return -1;
                }
            }
            remaining_bytes -= ret_value;
            received_bytes += ret_value;

            // make sure recv times out after SOCKET_RCVTIMEO_SEC if nothing is received
            if(remaining_bytes > 0 && ret_value == 0)
            {
                retry_counter--;
                tool::pauseThread();
            }
            if(!retry_counter)
            {
                    #ifdef SERVER
                    *global_info.stderrStream << tool::current_time_string() << "::sio::read_from_socket::ERROR::recv timeout exceeded." << std::endl;
                    #endif

                    #ifdef CLIENT
                    std::cerr << "sio::read_from_socket::ERROR::recv timeout exceeded." << std::endl;
                    #endif

                    return -1;
            }
        }
        return 0;
    }
}

#endif
