/// Minimal OpenSSL 3 binding for the TLS transport.
///
/// Only opaque pointers cross the boundary, so no struct layout depends on how
/// OpenSSL was built.
module ddhttpd.openssl;

version (DDHTTPD_OpenSSL):
package(ddhttpd):

import core.stdc.config : c_long, c_ulong;

extern (C) nothrow @nogc:

struct SSL_CTX;
struct SSL;
struct SSL_METHOD;
struct BIO;
struct BIO_METHOD;

enum int SSL_FILETYPE_PEM = 1;

enum int SSL_ERROR_NONE        = 0;
enum int SSL_ERROR_SSL         = 1;
enum int SSL_ERROR_WANT_READ   = 2;
enum int SSL_ERROR_WANT_WRITE  = 3;
enum int SSL_ERROR_SYSCALL     = 5;
enum int SSL_ERROR_ZERO_RETURN = 6;

enum ulong SSL_OP_NO_RENEGOTIATION = 1UL << 30;

enum int SSL_CTRL_MODE                  = 33;
enum int SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
enum c_long SSL_MODE_RELEASE_BUFFERS    = 0x10;
enum c_long TLS1_2_VERSION              = 0x0303;

enum int BIO_C_SET_BUF_MEM_EOF_RETURN = 130;

const(SSL_METHOD)* TLS_server_method();
SSL_CTX* SSL_CTX_new(const(SSL_METHOD)* method);
void SSL_CTX_free(SSL_CTX* ctx);
c_long SSL_CTX_ctrl(SSL_CTX* ctx, int cmd, c_long larg, void* parg);
ulong SSL_CTX_set_options(SSL_CTX* ctx, ulong options);
int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const(char)* file);
int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const(char)* file, int type);
int SSL_CTX_check_private_key(const(SSL_CTX)* ctx);

SSL* SSL_new(SSL_CTX* ctx);
void SSL_free(SSL* ssl);
void SSL_set_accept_state(SSL* ssl);
void SSL_set_bio(SSL* ssl, BIO* rbio, BIO* wbio);
int SSL_read(SSL* ssl, void* buf, int num);
int SSL_write(SSL* ssl, const(void)* buf, int num);
int SSL_pending(const(SSL)* ssl);
int SSL_shutdown(SSL* ssl);
int SSL_get_error(const(SSL)* ssl, int ret);

const(BIO_METHOD)* BIO_s_mem();
BIO* BIO_new(const(BIO_METHOD)* type);
int BIO_read(BIO* b, void* data, int dlen);
int BIO_write(BIO* b, const(void)* data, int dlen);
c_long BIO_ctrl(BIO* b, int cmd, c_long larg, void* parg);
size_t BIO_ctrl_pending(BIO* b);
void BIO_free_all(BIO* b);

c_ulong ERR_get_error();
void ERR_clear_error();
void ERR_error_string_n(c_ulong e, char* buf, size_t len);
