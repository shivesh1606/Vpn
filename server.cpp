// server.cpp
// simple VPN-like server (tun <-> tcp) with AES-256-CBC encryption
// Build: g++ server.cpp -o server -lcrypto

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <iostream>
#include <vector>
#include <openssl/rand.h>
#include <openssl/sha.h>

#define PORT 5555
#define BUFSIZE 2000
#define KEYLEN 32
#define IVLEN 16

int tun_alloc(const char *dev) {
    struct ifreq ifr;
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) { perror("open /dev/net/tun"); return -1; }
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (dev && *dev) strncpy(ifr.ifr_name, dev, IFNAMSIZ);
    if (ioctl(fd, TUNSETIFF, (void *)&ifr) < 0) { perror("ioctl TUNSETIFF"); close(fd); return -1; }
    return fd;
}

void derive_key(const std::string &pass, unsigned char key[KEYLEN]) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)pass.data(), pass.size(), hash);
    memcpy(key, hash, KEYLEN);
}

bool aes_encrypt(const unsigned char *key, const unsigned char *iv,
                 const unsigned char *in, int inlen,
                 std::vector<unsigned char> &out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len; int ciphertext_len;
    out.resize(inlen + EVP_CIPHER_block_size(EVP_aes_256_cbc()));
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) { EVP_CIPHER_CTX_free(ctx); return false; }
    if (1 != EVP_EncryptUpdate(ctx, out.data(), &len, in, inlen)) { EVP_CIPHER_CTX_free(ctx); return false; }
    ciphertext_len = len;
    if (1 != EVP_EncryptFinal_ex(ctx, out.data() + len, &len)) { EVP_CIPHER_CTX_free(ctx); return false; }
    ciphertext_len += len;
    out.resize(ciphertext_len);
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

bool aes_decrypt(const unsigned char *key, const unsigned char *iv,
                 const unsigned char *in, int inlen,
                 std::vector<unsigned char> &out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len; int plaintext_len;
    out.resize(inlen);
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) { EVP_CIPHER_CTX_free(ctx); return false; }
    if (1 != EVP_DecryptUpdate(ctx, out.data(), &len, in, inlen)) { EVP_CIPHER_CTX_free(ctx); return false; }
    plaintext_len = len;
    if (1 != EVP_DecryptFinal_ex(ctx, out.data() + len, &len)) { EVP_CIPHER_CTX_free(ctx); return false; }
    plaintext_len += len;
    out.resize(plaintext_len);
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

int create_server_socket(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return -1; }
    int opt = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); close(s); return -1; }
    if (listen(s, 1) < 0) { perror("listen"); close(s); return -1; }
    return s;
}

int main(int argc, char **argv) {
    const char *dev = "tun0";
    std::string pass = "secretpass"; // change or pass via argv/env
    if (argc > 1) pass = argv[1];
    if (argc > 2) dev = argv[2];

    OpenSSL_add_all_algorithms();
    unsigned char key[KEYLEN];
    derive_key(pass, key);

    int tun = tun_alloc(dev);
    if (tun < 0) return 1;
    std::cout << "TUN fd: " << tun << " device " << dev << std::endl;

    int srv = create_server_socket(PORT);
    if (srv < 0) return 1;
    std::cout << "Listening on port " << PORT << std::endl;
    int client_fd = accept(srv, NULL, NULL);
    if (client_fd < 0) { perror("accept"); close(srv); return 1; }
    std::cout << "Client connected\n";

    fd_set rdset;
    while (true) {
        FD_ZERO(&rdset);
        FD_SET(tun, &rdset);
        FD_SET(client_fd, &rdset);
        int maxfd = std::max(tun, client_fd) + 1;
        int ret = select(maxfd, &rdset, NULL, NULL, NULL);
        if (ret < 0) { perror("select"); break; }

        if (FD_ISSET(tun, &rdset)) {
            unsigned char buffer[BUFSIZE];
            int n = read(tun, buffer, sizeof(buffer));
            if (n <= 0) { perror("read tun"); break; }
            unsigned char iv[IVLEN];
            if (1 != RAND_bytes(iv, IVLEN)) { perror("RAND_bytes"); break; }
            std::vector<unsigned char> cipher;
            if (!aes_encrypt(key, iv, buffer, n, cipher)) { fprintf(stderr,"encrypt fail\n"); break; }
            // send: IV (16) + length(4) + ciphertext
            uint32_t clen = htonl((uint32_t)cipher.size());
            if (write(client_fd, iv, IVLEN) != IVLEN) { perror("write iv"); break; }
            if (write(client_fd, &clen, sizeof(clen)) != sizeof(clen)) { perror("write len"); break; }
            if (write(client_fd, cipher.data(), cipher.size()) != (ssize_t)cipher.size()) { perror("write cipher"); break; }
        }

        if (FD_ISSET(client_fd, &rdset)) {
            unsigned char iv[IVLEN];
            ssize_t r = read(client_fd, iv, IVLEN);
            if (r == 0) { std::cout<<"peer closed\n"; break; }
            if (r != IVLEN) { perror("read iv"); break; }
            uint32_t clen_n;
            if (read(client_fd, &clen_n, sizeof(clen_n)) != sizeof(clen_n)) { perror("read len"); break; }
            uint32_t clen = ntohl(clen_n);
            if (clen > 10000) { fprintf(stderr,"packet too large %u\n",clen); break; }
            std::vector<unsigned char> cipher(clen);
            size_t got = 0;
            while (got < clen) {
                ssize_t g = read(client_fd, cipher.data() + got, clen - got);
                if (g <= 0) { perror("read cipher"); goto end; }
                got += g;
            }
            std::vector<unsigned char> plain;
            if (!aes_decrypt(key, iv, cipher.data(), cipher.size(), plain)) { fprintf(stderr,"decrypt fail\n"); break; }
            if (write(tun, plain.data(), plain.size()) != (ssize_t)plain.size()) { perror("write tun"); break; }
        }
    }
end:
    close(client_fd); close(srv); close(tun);
    return 0;
}
