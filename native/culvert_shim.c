/* Expose nanosecond stat timestamps and privileged environment checks. */
#if defined(__linux__)
#define _GNU_SOURCE
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#include "culvert_shim.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "culvert requires OpenSSL 3.5 or later"
#endif

enum { RECORD_SIZE = 16384, BIO_CAPACITY = 65536 };

struct session {
    SSL *ssl;
    BIO *network;
    /* In pinned mode, the DER encoding the server's certificate must equal. */
    unsigned char *pinned;
    size_t pinned_size;
};

static pthread_once_t class_once = PTHREAD_ONCE_INIT;
static lean_external_class *session_class;

static void dispose(struct session *session)
{
    SSL_free(session->ssl);
    BIO_free(session->network);
    OPENSSL_free(session->pinned);
    session->ssl = NULL;
    session->network = NULL;
    session->pinned = NULL;
}

static void finalize(void *data)
{
    struct session *session = data;
    dispose(session);
    free(session);
}

static void foreach(void *data, b_lean_obj_arg visit)
{
    (void)data;
    (void)visit;
}

static void register_class(void)
{
    session_class = lean_register_external_class(finalize, foreach);
}

/* Append `part` to `message`, after ": " unless it is the first part. Truncates silently. */
static void append(char *message, size_t size, size_t *used, const char *part)
{
    if (*used >= size - 1)
        return;
    int n = snprintf(message + *used, size - *used, "%s%s", *used ? ": " : "", part);
    if (n > 0)
        *used += (size_t)n < size - *used ? (size_t)n : size - 1 - *used;
}

/* Whether `queued` only reports that a lower layer failed, as "ASN1 lib" or a nested ASN.1
   error does. Since OpenSSL 3.1 a failed allocation queues no error of its own, so a chain
   that starts with one of these has nothing beneath it, whereas malformed input starts with
   a reason that names the problem. */
static int reports_nothing_beneath(unsigned long queued)
{
    if (ERR_SYSTEM_ERROR(queued))
        return 0;
    int reason = ERR_GET_REASON(queued);
    if (!(ERR_GET_RFLAGS(queued) & ERR_RFLAG_COMMON))
        return 0;
    /* The common reasons below 256 are the ERR_R_*_LIB codes, one for each library. */
    int base = reason & ((1 << ERR_RFLAGS_OFFSET) - 1);
    return base < 256 || reason == ERR_R_NESTED_ASN1_ERROR;
}

/* Raise a failure of `kind`, and drain the OpenSSL error queue into its details. A failed
   SSL operation is reclassified as a verification failure or a truncation when OpenSSL
   reports one, and a trust-store or argument failure as internal when OpenSSL could not
   allocate, since parsing a caller's input can fail for either reason. OpenSSL 4 reports
   the allocation; for an argument OpenSSL 3 leaves only an error chain with nothing beneath
   it. */
static lean_obj_res error(enum tls_failure kind, const char *summary, SSL *ssl)
{
    char message[1024];
    size_t used = 0;
    message[0] = '\0';
    if (summary)
        append(message, sizeof(message), &used, summary);
    uint32_t code = 0;
    long verify = ssl ? SSL_get_verify_result(ssl) : X509_V_OK;
    if (kind == TLS_FAIL_PROTOCOL && verify != X509_V_OK) {
        kind = TLS_FAIL_VERIFY;
        if (verify > 0 && verify <= 0xFFFFFF)
            code = (uint32_t)verify << 8;
        append(message, sizeof(message), &used, X509_verify_cert_error_string(verify));
    }
    if (kind == TLS_FAIL_ARGUMENT && reports_nothing_beneath(ERR_peek_error()))
        kind = TLS_FAIL_INTERNAL;
    for (unsigned long queued; (queued = ERR_get_error()) != 0;) {
        if (kind == TLS_FAIL_PROTOCOL && ERR_GET_LIB(queued) == ERR_LIB_SSL &&
            ERR_GET_REASON(queued) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
            kind = TLS_FAIL_TRUNCATED;
        /* OpenSSL before 3.6 does not report a failed realloc, so that stays a trust failure. */
        if ((kind == TLS_FAIL_TRUST || kind == TLS_FAIL_ARGUMENT) &&
            (ERR_SYSTEM_ERROR(queued) ? ERR_GET_REASON(queued) == ENOMEM
                                      : ERR_GET_REASON(queued) == ERR_R_MALLOC_FAILURE))
            kind = TLS_FAIL_INTERNAL;
        char detail[256];
        ERR_error_string_n(queued, detail, sizeof(detail));
        append(message, sizeof(message), &used, detail);
    }
    code |= (uint32_t)kind;
    return lean_io_result_mk_error(lean_mk_io_error_other_error(code, lean_mk_string(message)));
}

/* The system store has its own slot. Limit the number of retained PEM bundles. */
enum { PEM_CACHE_SIZE = 8 };

struct trust_key {
    struct stat file;
    struct stat directory;
    const char *directory_path;
};

struct cached_context {
    SSL_CTX *ctx;
    struct trust_key key;
};

static pthread_mutex_t context_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cached_context system_context, pem_contexts[PEM_CACHE_SIZE];
static size_t next_pem_context;

static const char *trust_env(const char *name)
{
#if defined(__linux__)
    return secure_getenv(name);
#elif defined(__APPLE__)
    return issetugid() ? NULL : getenv(name);
#else
    return getenv(name);
#endif
}

static int trust_key(const char *path, struct trust_key *key)
{
    const char *file = path;
    if (!*path) {
        file = trust_env(X509_get_default_cert_file_env());
        if (!file)
            file = X509_get_default_cert_file();

        const char *directory = trust_env(X509_get_default_cert_dir_env());
        if (!directory)
            directory = X509_get_default_cert_dir();
        /* Leave relative paths and directory lists to OpenSSL on every connection. */
        if ((*directory && *directory != '/') || strchr(directory, ':'))
            return 0;
        key->directory_path = directory;
        if (*directory && stat(directory, &key->directory) != 0) {
            if (errno != ENOENT && errno != ENOTDIR)
                return 0;
            key->directory = (struct stat){0};
        }
    }
    return stat(file, &key->file) == 0 && S_ISREG(key->file.st_mode);
}

#if defined(__APPLE__)
#define st_mtim st_mtimespec
#define st_ctim st_ctimespec
#endif

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_mode == b->st_mode &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int same_trust(const struct trust_key *a, const struct trust_key *b)
{
    return same_file(&a->file, &b->file) &&
           (!a->directory_path || (strcmp(a->directory_path, b->directory_path) == 0 &&
                                   same_file(&a->directory, &b->directory)));
}

static struct cached_context *find_context(const struct trust_key *key)
{
    if (key->directory_path)
        return system_context.ctx && same_trust(key, &system_context.key) ? &system_context : NULL;
    for (size_t i = 0; i < PEM_CACHE_SIZE; ++i)
        if (pem_contexts[i].ctx && same_trust(key, &pem_contexts[i].key))
            return &pem_contexts[i];
    return NULL;
}

/* Why session setup failed. */
struct failure {
    enum tls_failure kind;
    const char *summary;
};

/* A client context with the settings every session shares, and no trust store. */
static SSL_CTX *base_client_context(struct failure *failure)
{
    *failure = (struct failure){TLS_FAIL_INTERNAL, "could not configure OpenSSL client context"};
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return ctx;
}

static SSL_CTX *new_client_context(const char *path, struct failure *failure)
{
    SSL_CTX *ctx = base_client_context(failure);
    if (!ctx)
        return NULL;
    /* OpenSSL accepts missing or malformed defaults, so the system store fails to load only
       when an allocation fails. A tolerated failure above may have left an error queued. */
    *failure = (struct failure){*path ? TLS_FAIL_TRUST : TLS_FAIL_INTERNAL,
                                "could not load certificate authorities"};
    ERR_clear_error();
    if (*path ? SSL_CTX_load_verify_locations(ctx, path, NULL) : SSL_CTX_set_default_verify_paths(ctx))
        return ctx;
    SSL_CTX_free(ctx);
    return NULL;
}

static SSL_CTX *client_context(const char *path, struct failure *failure)
{
    *failure = (struct failure){TLS_FAIL_INTERNAL, "could not retain OpenSSL client context"};
    struct trust_key key = {0}, after = {0};
    if (!trust_key(path, &key))
        return new_client_context(path, failure);

    pthread_mutex_lock(&context_lock);
    struct cached_context *cached = find_context(&key);
    SSL_CTX *ctx = cached && SSL_CTX_up_ref(cached->ctx) ? cached->ctx : NULL;
    pthread_mutex_unlock(&context_lock);
    if (cached)
        return ctx;

    /* Parsing can block. A concurrent miss may load its own context. */
    ctx = new_client_context(path, failure);
    if (!ctx || !trust_key(path, &after) || !same_trust(&key, &after))
        return ctx;
    /* OpenSSL accepts missing or unreadable defaults. Retry those on the next connection. */
    if (!*path) {
        STACK_OF(X509_OBJECT) *objects = X509_STORE_get1_objects(SSL_CTX_get_cert_store(ctx));
        int count = sk_X509_OBJECT_num(objects);
        sk_X509_OBJECT_pop_free(objects, X509_OBJECT_free);
        if (count <= 0) {
            ERR_clear_error();
            return ctx;
        }
    }

    char *directory = key.directory_path ? strdup(key.directory_path) : NULL;
    if (key.directory_path && !directory)
        return ctx;
    key.directory_path = directory;

    struct cached_context replaced = {0};
    pthread_mutex_lock(&context_lock);
    cached = find_context(&key);
    if (!cached && SSL_CTX_up_ref(ctx)) {
        cached = &system_context;
        if (*path) {
            cached = &pem_contexts[next_pem_context];
            next_pem_context = (next_pem_context + 1) % PEM_CACHE_SIZE;
        }
        replaced = *cached;
        *cached = (struct cached_context){ .ctx = ctx, .key = key };
        directory = NULL;
    }
    pthread_mutex_unlock(&context_lock);
    free(directory);
    free((void *)replaced.key.directory_path);
    SSL_CTX_free(replaced.ctx);
    return ctx;
}

static lean_object *byte_array(const unsigned char *bytes, size_t size)
{
    lean_object *array = lean_alloc_sarray(1, size, size);
    if (size != 0)
        memcpy(lean_sarray_cptr(array), bytes, size);
    return array;
}

static lean_obj_res result(enum tls_status status, size_t count, lean_object *bytes)
{
    lean_object *value = lean_alloc_ctor(0, 3, 0);
    lean_ctor_set(value, 0, lean_box((size_t)status));
    lean_ctor_set(value, 1, lean_box(count));
    lean_ctor_set(value, 2, bytes ? bytes : byte_array(NULL, 0));
    return lean_io_result_mk_ok(value);
}

static lean_obj_res ssl_result(SSL *ssl, int code)
{
    switch (code) {
    case SSL_ERROR_WANT_READ:
        ERR_clear_error();
        return result(TLS_WANT_READ, 0, NULL);
    case SSL_ERROR_WANT_WRITE:
        ERR_clear_error();
        return result(TLS_WANT_WRITE, 0, NULL);
    case SSL_ERROR_ZERO_RETURN:
        ERR_clear_error();
        return result(TLS_CLEAN_EOF, 0, NULL);
    default:
        return error(TLS_FAIL_PROTOCOL, NULL, ssl);
    }
}

/* Every entry point below that takes a handle checks for this first, since dispose clears
   the session's pointers. Calls on one handle must still not overlap. */
static lean_obj_res disposed(void)
{
    ERR_clear_error();
    return error(TLS_FAIL_CLOSED, "session is disposed", NULL);
}

lean_obj_res culvert_is_numeric_host(b_lean_obj_arg host)
{
    const char *name = lean_string_cstr(host);
    if (!*name || strlen(name) != lean_string_size(host) - 1)
        return lean_io_result_mk_ok(lean_box(0));
    struct in_addr addr;
    if (inet_aton(name, &addr) != 0)
        return lean_io_result_mk_ok(lean_box(1));
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_flags = AI_NUMERICHOST };
    struct addrinfo *res = NULL;
    if (getaddrinfo(name, NULL, &hints, &res) == 0) {
        freeaddrinfo(res);
        return lean_io_result_mk_ok(lean_box(1));
    }
    return lean_io_result_mk_ok(lean_box(0));
}

/* Free a session that failed to start, raising `failure`. */
static lean_obj_res session_failure(struct session *session, struct failure failure)
{
    lean_object *result = error(failure.kind, failure.summary, session->ssl);
    finalize(session);
    return result;
}

/* Create the session's SSL from `ctx`, releasing the caller's reference to `ctx`. */
static int new_ssl(struct session *session, SSL_CTX *ctx, struct failure *failure)
{
    *failure = (struct failure){TLS_FAIL_INTERNAL, "could not allocate an OpenSSL session"};
    session->ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    return session->ssl != NULL;
}

/* Connect the session's SSL to a new BIO pair in client mode, and hand the session to Lean. */
static lean_obj_res start_session(struct session *session)
{
    BIO *internal = NULL;
    if (!BIO_new_bio_pair(&internal, BIO_CAPACITY, &session->network, BIO_CAPACITY)) {
        BIO_free(internal);
        return session_failure(session,
                               (struct failure){TLS_FAIL_INTERNAL, "could not allocate a BIO pair"});
    }
    SSL_set_bio(session->ssl, internal, internal);
    SSL_set_connect_state(session->ssl);
    pthread_once(&class_once, register_class);
    return lean_io_result_mk_ok(lean_alloc_external(session_class, session));
}

/* Refuse an encrypted PEM block rather than prompt for its password on the terminal. */
static int no_password(char *buffer, int size, int rwflag, void *data)
{
    (void)buffer;
    (void)size;
    (void)rwflag;
    (void)data;
    return -1;
}

lean_obj_res culvert_create(b_lean_obj_arg identity, uint8_t is_ip, b_lean_obj_arg ca_file)
{
    ERR_clear_error();
    const char *name = lean_string_cstr(identity);
    const char *path = lean_string_cstr(ca_file);
    if (!*name || strlen(name) != lean_string_size(identity) - 1 ||
        strlen(path) != lean_string_size(ca_file) - 1)
        return error(TLS_FAIL_ARGUMENT, "invalid peer identity or trust path", NULL);
    /* SNI rejects a longer name with a queued error, so it must be refused here. */
    if (!is_ip && strlen(name) > TLSEXT_MAXLEN_host_name)
        return error(TLS_FAIL_ARGUMENT, "DNS name is longer than 255 bytes", NULL);

    struct session *session = calloc(1, sizeof(*session));
    if (!session)
        return error(TLS_FAIL_INTERNAL, "could not allocate a session", NULL);
    struct failure failure;
    SSL_CTX *ctx = client_context(path, &failure);
    if (!ctx || !new_ssl(session, ctx, &failure))
        return session_failure(session, failure);

    SSL *ssl = session->ssl;
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    /* The identity setters reject an identity without queuing an error, and OpenSSL 4
       rejects more DNS names than OpenSSL 3. A failed allocation queues one. */
    ERR_clear_error();
    if (!(is_ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name)
                : X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), name, 0))) {
        failure = ERR_peek_error()
                      ? (struct failure){TLS_FAIL_INTERNAL, "could not configure certificate identity"}
                      : (struct failure){TLS_FAIL_ARGUMENT, is_ip ? "invalid IP address" : "invalid DNS name"};
        return session_failure(session, failure);
    }
    failure = (struct failure){TLS_FAIL_INTERNAL, "could not configure SNI"};
    if (!is_ip && !SSL_set_tlsext_host_name(ssl, name))
        return session_failure(session, failure);
    return start_session(session);
}

/* Accept the server only if the certificate it presented is the pinned one, byte for byte.
   Chain-building and trust errors are overridden for that certificate, since the pin is the
   trust decision, but the certificate must still be within its validity period. An override
   clears the error, so that a later failure is not misreported as a verification failure. */
static int pin_verify(int ok, X509_STORE_CTX *store)
{
    SSL *ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
    struct session *session = ssl ? SSL_get_app_data(ssl) : NULL;
    X509 *presented = X509_STORE_CTX_get0_cert(store);
    unsigned char *der = NULL;
    int size = presented ? i2d_X509(presented, &der) : -1;
    int match = session && session->pinned && size >= 0 && (size_t)size == session->pinned_size &&
                memcmp(der, session->pinned, session->pinned_size) == 0;
    OPENSSL_free(der);
    if (!match) {
        X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    if (ok)
        return 1;
    switch (X509_STORE_CTX_get_error(store)) {
    case X509_V_ERR_CERT_NOT_YET_VALID:
    case X509_V_ERR_CERT_HAS_EXPIRED:
        return 0;
    default:
        X509_STORE_CTX_set_error(store, X509_V_OK);
        return 1;
    }
}

/* Parse `bytes` as one certificate, PEM if it starts with a PEM header and DER otherwise. */
static X509 *parse_certificate(b_lean_obj_arg bytes)
{
    static const char header[] = "-----BEGIN";
    const unsigned char *data = lean_sarray_cptr(bytes);
    size_t size = lean_sarray_size(bytes);
    if (size > INT_MAX)
        return NULL;
    if (size >= sizeof(header) - 1 && memcmp(data, header, sizeof(header) - 1) == 0) {
        BIO *bio = BIO_new_mem_buf(data, (int)size);
        X509 *certificate = bio ? PEM_read_bio_X509(bio, NULL, no_password, NULL) : NULL;
        BIO_free(bio);
        return certificate;
    }
    const unsigned char *cursor = data;
    X509 *certificate = d2i_X509(NULL, &cursor, (long)size);
    if (certificate && cursor != data + size) {
        X509_free(certificate);
        return NULL;
    }
    return certificate;
}

lean_obj_res culvert_create_pinned(b_lean_obj_arg certificate)
{
    ERR_clear_error();
    struct session *session = calloc(1, sizeof(*session));
    if (!session)
        return error(TLS_FAIL_INTERNAL, "could not allocate a session", NULL);
    struct failure failure = {TLS_FAIL_ARGUMENT, "invalid pinned certificate"};
    X509 *pinned = parse_certificate(certificate);
    if (!pinned)
        return session_failure(session, failure);
    unsigned char *der = NULL;
    int size = i2d_X509(pinned, &der);
    X509_free(pinned);
    failure = (struct failure){TLS_FAIL_INTERNAL, "could not encode the pinned certificate"};
    if (size <= 0)
        return session_failure(session, failure);
    session->pinned = der;
    session->pinned_size = (size_t)size;

    /* No trust store, so pinned sessions never share a cached context. */
    SSL_CTX *ctx = base_client_context(&failure);
    if (!ctx || !new_ssl(session, ctx, &failure))
        return session_failure(session, failure);
    failure = (struct failure){TLS_FAIL_INTERNAL, "could not configure certificate pinning"};
    if (!SSL_set_app_data(session->ssl, session))
        return session_failure(session, failure);
    SSL_set_verify(session->ssl, SSL_VERIFY_PEER, pin_verify);
    return start_session(session);
}

/* A read-only BIO over a ByteArray, or NULL if it is too large or cannot be allocated. */
static BIO *bytes_bio(b_lean_obj_arg bytes)
{
    size_t size = lean_sarray_size(bytes);
    return size > INT_MAX ? NULL : BIO_new_mem_buf(lean_sarray_cptr(bytes), (int)size);
}

/* Whether the last queued error is PEM's for input that holds no further PEM block. */
static int no_more_pem(void)
{
    unsigned long last = ERR_peek_last_error();
    return ERR_GET_LIB(last) == ERR_LIB_PEM && ERR_GET_REASON(last) == PEM_R_NO_START_LINE;
}

lean_obj_res culvert_use_credential(b_lean_obj_arg handle, b_lean_obj_arg certificate,
                                    b_lean_obj_arg key)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    ERR_clear_error();
    SSL *ssl = session->ssl;
    BIO *bio = bytes_bio(certificate);
    if (!bio)
        return error(lean_sarray_size(certificate) > INT_MAX ? TLS_FAIL_ARGUMENT : TLS_FAIL_INTERNAL,
                     "could not read the client certificate", NULL);
    /* Parse failures are the caller's, unless OpenSSL reports that it could not allocate. */
    X509 *leaf = PEM_read_bio_X509(bio, NULL, no_password, NULL);
    int used = leaf && SSL_use_certificate(ssl, leaf);
    X509_free(leaf);
    if (!used) {
        BIO_free(bio);
        return error(TLS_FAIL_ARGUMENT, "invalid client certificate", NULL);
    }
    for (;;) {
        X509 *intermediate = PEM_read_bio_X509(bio, NULL, no_password, NULL);
        if (!intermediate) {
            if (!no_more_pem()) {
                BIO_free(bio);
                return error(TLS_FAIL_ARGUMENT, "invalid client certificate chain", NULL);
            }
            ERR_clear_error();
            break;
        }
        if (!SSL_add0_chain_cert(ssl, intermediate)) {
            X509_free(intermediate);
            BIO_free(bio);
            return error(TLS_FAIL_INTERNAL, "could not add a client certificate to the chain", NULL);
        }
    }
    BIO_free(bio);

    bio = bytes_bio(key);
    if (!bio)
        return error(lean_sarray_size(key) > INT_MAX ? TLS_FAIL_ARGUMENT : TLS_FAIL_INTERNAL,
                     "could not read the client private key", NULL);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, no_password, NULL);
    BIO_free(bio);
    used = pkey && SSL_use_PrivateKey(ssl, pkey);
    EVP_PKEY_free(pkey);
    if (!used)
        return error(TLS_FAIL_ARGUMENT, "invalid client private key", NULL);
    if (!SSL_check_private_key(ssl))
        return error(TLS_FAIL_ARGUMENT, "client private key does not match its certificate", NULL);
    return lean_io_result_mk_ok(lean_box(0));
}

lean_obj_res culvert_handshake(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    ERR_clear_error();
    int rc = SSL_do_handshake(session->ssl);
    /* SSL_get_error must run on this thread before any other OpenSSL call. */
    return rc == 1 ? result(TLS_DONE, 0, NULL)
                   : ssl_result(session->ssl, SSL_get_error(session->ssl, rc));
}

lean_obj_res culvert_read(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    unsigned char bytes[RECORD_SIZE];
    size_t count;
    ERR_clear_error();
    int rc = SSL_read_ex(session->ssl, bytes, sizeof(bytes), &count);
    return rc == 1 ? result(TLS_DONE, count, byte_array(bytes, count))
                   : ssl_result(session->ssl, SSL_get_error(session->ssl, rc));
}

lean_obj_res culvert_write(b_lean_obj_arg handle, b_lean_obj_arg bytes, size_t offset)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    size_t length = lean_sarray_size(bytes);
    if (offset >= length)
        return error(TLS_FAIL_INTERNAL, "invalid write offset", NULL);
    length -= offset;
    if (length > RECORD_SIZE)
        length = RECORD_SIZE;
    size_t count;
    ERR_clear_error();
    int rc = SSL_write_ex(session->ssl, lean_sarray_cptr(bytes) + offset, length, &count);
    return rc == 1 ? result(TLS_DONE, count, NULL) : ssl_result(session->ssl, SSL_get_error(session->ssl, rc));
}

lean_obj_res culvert_shutdown(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    ERR_clear_error();
    int rc = SSL_shutdown(session->ssl);
    if (rc == 1)
        return result(TLS_DONE, 0, NULL);
    int code = SSL_get_error(session->ssl, rc);
    int shutdown = SSL_get_shutdown(session->ssl);
    if ((rc == 0 && code != SSL_ERROR_WANT_WRITE) ||
        (code == SSL_ERROR_WANT_READ && (shutdown & SSL_SENT_SHUTDOWN) &&
         !(shutdown & SSL_RECEIVED_SHUTDOWN))) {
        ERR_clear_error();
        return result(TLS_SHUTDOWN_SENT, 0, NULL);
    }
    return ssl_result(session->ssl, code);
}

lean_obj_res culvert_feed(b_lean_obj_arg handle, b_lean_obj_arg bytes, size_t offset)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->network)
        return disposed();
    size_t length = lean_sarray_size(bytes);
    if (offset >= length)
        return error(TLS_FAIL_INTERNAL, "invalid feed offset", NULL);
    size_t count;
    ERR_clear_error();
    if (!BIO_write_ex(session->network, lean_sarray_cptr(bytes) + offset, length - offset, &count)) {
        if (!BIO_should_retry(session->network))
            return error(TLS_FAIL_INTERNAL, "could not feed ciphertext", NULL);
        count = 0;
    }
    return lean_io_result_mk_ok(lean_box(count));
}

lean_obj_res culvert_drain(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->network)
        return disposed();
    size_t pending = BIO_ctrl_pending(session->network);
    if (pending == 0)
        return lean_io_result_mk_ok(byte_array(NULL, 0));

    /* Ciphertext can exceed the plaintext record size. Drain the bounded BIO in one batch. */
    lean_object *bytes = lean_alloc_sarray(1, 0, pending);
    size_t count;
    ERR_clear_error();
    if (!BIO_read_ex(session->network, lean_sarray_cptr(bytes), pending, &count)) {
        lean_dec(bytes);
        return error(TLS_FAIL_INTERNAL, "could not drain ciphertext", NULL);
    }
    lean_sarray_set_size(bytes, count);
    return lean_io_result_mk_ok(bytes);
}

lean_obj_res culvert_end_input(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->network)
        return disposed();
    ERR_clear_error();
    if (BIO_shutdown_wr(session->network) != 1)
        return error(TLS_FAIL_INTERNAL, "could not mark transport EOF", NULL);
    return lean_io_result_mk_ok(lean_box(0));
}

lean_obj_res culvert_limit_tls12(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    ERR_clear_error();
    if (!SSL_set_max_proto_version(session->ssl, TLS1_2_VERSION))
        return error(TLS_FAIL_INTERNAL, "could not limit the session to TLS 1.2", NULL);
    return lean_io_result_mk_ok(lean_box(0));
}

lean_obj_res culvert_take_input(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    if (!session->ssl)
        return disposed();
    /* Ciphertext fed to the pair but not yet read by the session waits on its read side. */
    BIO *input = SSL_get_rbio(session->ssl);
    size_t pending = BIO_ctrl_pending(input);
    lean_object *bytes = lean_alloc_sarray(1, 0, pending);
    size_t count = 0;
    ERR_clear_error();
    if (pending != 0 && !BIO_read_ex(input, lean_sarray_cptr(bytes), pending, &count)) {
        lean_dec(bytes);
        return error(TLS_FAIL_INTERNAL, "could not take unread input", NULL);
    }
    lean_sarray_set_size(bytes, count);
    return lean_io_result_mk_ok(bytes);
}

/* Implements BaseIO Unit: EIO Empty erases the IO result wrapper and returns Unit. */
lean_obj_res culvert_dispose(b_lean_obj_arg handle)
{
    dispose(lean_get_external_data(handle));
    return lean_box(0);
}
