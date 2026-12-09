#include "tls_shim.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "tls-stream requires OpenSSL 3.5 or later"
#endif

enum { RECORD_SIZE = 16384, BIO_CAPACITY = 65536 };

struct session {
    SSL *ssl;
    BIO *network;
};

static pthread_once_t class_once = PTHREAD_ONCE_INIT;
static lean_external_class *session_class;

static void dispose(struct session *session)
{
    SSL_free(session->ssl);
    BIO_free(session->network);
    session->ssl = NULL;
    session->network = NULL;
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

static lean_obj_res error(const char *operation, SSL *ssl)
{
    char message[1024];
    size_t used = (size_t)snprintf(message, sizeof(message), "TLS %s", operation);
    long verify = ssl ? SSL_get_verify_result(ssl) : X509_V_OK;
    if (verify != X509_V_OK)
        used += (size_t)snprintf(message + used, sizeof(message) - used, ": %s",
                                X509_verify_cert_error_string(verify));
    for (unsigned long code; (code = ERR_get_error()) != 0;) {
        if (used >= sizeof(message) - 2)
            continue;
        char detail[256];
        ERR_error_string_n(code, detail, sizeof(detail));
        used += (size_t)snprintf(message + used, sizeof(message) - used, ": %s", detail);
    }
    return lean_io_result_mk_error(lean_mk_io_user_error(lean_mk_string(message)));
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

static lean_obj_res ssl_result(SSL *ssl, int code, const char *operation)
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
        return error(operation, ssl);
    }
}

lean_obj_res tls_stream_create(b_lean_obj_arg identity, uint8_t is_ip, b_lean_obj_arg ca_file)
{
    ERR_clear_error();
    const char *name = lean_string_cstr(identity);
    const char *path = lean_string_cstr(ca_file);
    if (!*name || strlen(name) != lean_string_size(identity) - 1 ||
        strlen(path) != lean_string_size(ca_file) - 1)
        return error("invalid peer identity or trust path", NULL);

    struct session *session = calloc(1, sizeof(*session));
    if (!session)
        return error("could not allocate a session", NULL);
    const char *failure = "could not configure OpenSSL client context";
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    BIO *internal = NULL;
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION))
        goto fail;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    failure = "could not load certificate authorities";
    if (!(*path ? SSL_CTX_load_verify_locations(ctx, path, NULL)
                : SSL_CTX_set_default_verify_paths(ctx)))
        goto fail;

    failure = "could not allocate an OpenSSL session";
    session->ssl = SSL_new(ctx);
    if (!session->ssl)
        goto fail;
    SSL_CTX_free(ctx);
    ctx = NULL;

    failure = "could not configure certificate identity";
    SSL *ssl = session->ssl;
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (is_ip) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name))
            goto fail;
    } else if (!X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), name, 0) || !SSL_set_tlsext_host_name(ssl, name)) {
        goto fail;
    }

    failure = "could not allocate a BIO pair";
    if (!BIO_new_bio_pair(&internal, BIO_CAPACITY, &session->network, BIO_CAPACITY))
        goto fail;
    SSL_set_bio(ssl, internal, internal);
    SSL_set_connect_state(ssl);

    pthread_once(&class_once, register_class);
    return lean_io_result_mk_ok(lean_alloc_external(session_class, session));
fail: {
        lean_object *failure_result = error(failure, session->ssl);
        SSL_CTX_free(ctx);
        BIO_free(internal);
        finalize(session);
        return failure_result;
    }
}

lean_obj_res tls_stream_handshake(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    ERR_clear_error();
    int rc = SSL_do_handshake(session->ssl);
    /* SSL_get_error must run on this thread before any other OpenSSL call. */
    return rc == 1 ? result(TLS_DONE, 0, NULL)
                   : ssl_result(session->ssl, SSL_get_error(session->ssl, rc), "handshake failed");
}

lean_obj_res tls_stream_read(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    unsigned char bytes[RECORD_SIZE];
    size_t count;
    ERR_clear_error();
    int rc = SSL_read_ex(session->ssl, bytes, sizeof(bytes), &count);
    return rc == 1 ? result(TLS_DONE, count, byte_array(bytes, count))
                   : ssl_result(session->ssl, SSL_get_error(session->ssl, rc), "read failed");
}

lean_obj_res tls_stream_write(b_lean_obj_arg handle, b_lean_obj_arg bytes, size_t offset)
{
    struct session *session = lean_get_external_data(handle);
    size_t length = lean_sarray_size(bytes);
    if (offset >= length)
        return error("invalid write offset", NULL);
    length -= offset;
    if (length > RECORD_SIZE)
        length = RECORD_SIZE;
    size_t count;
    ERR_clear_error();
    int rc = SSL_write_ex(session->ssl, lean_sarray_cptr(bytes) + offset, length, &count);
    return rc == 1 ? result(TLS_DONE, count, NULL) : ssl_result(session->ssl, SSL_get_error(session->ssl, rc), "write failed");
}

lean_obj_res tls_stream_shutdown(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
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
    return ssl_result(session->ssl, code, "shutdown failed");
}

lean_obj_res tls_stream_feed(b_lean_obj_arg handle, b_lean_obj_arg bytes, size_t offset)
{
    struct session *session = lean_get_external_data(handle);
    size_t length = lean_sarray_size(bytes);
    if (offset >= length)
        return error("invalid feed offset", NULL);
    size_t count;
    ERR_clear_error();
    if (!BIO_write_ex(session->network, lean_sarray_cptr(bytes) + offset, length - offset, &count)) {
        if (!BIO_should_retry(session->network))
            return error("could not feed ciphertext", NULL);
        count = 0;
    }
    return lean_io_result_mk_ok(lean_box(count));
}

lean_obj_res tls_stream_drain(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    size_t pending = BIO_ctrl_pending(session->network);
    if (pending == 0)
        return lean_io_result_mk_ok(byte_array(NULL, 0));

    /* Ciphertext can exceed the plaintext record size. Drain the bounded BIO in one batch. */
    lean_object *bytes = lean_alloc_sarray(1, 0, pending);
    size_t count;
    ERR_clear_error();
    if (!BIO_read_ex(session->network, lean_sarray_cptr(bytes), pending, &count)) {
        lean_dec(bytes);
        return error("could not drain ciphertext", NULL);
    }
    lean_sarray_set_size(bytes, count);
    return lean_io_result_mk_ok(bytes);
}

lean_obj_res tls_stream_end_input(b_lean_obj_arg handle)
{
    struct session *session = lean_get_external_data(handle);
    ERR_clear_error();
    if (BIO_shutdown_wr(session->network) != 1)
        return error("could not mark transport EOF", NULL);
    return lean_io_result_mk_ok(lean_box(0));
}

lean_obj_res tls_stream_dispose(b_lean_obj_arg handle)
{
    dispose(lean_get_external_data(handle));
    return lean_io_result_mk_ok(lean_box(0));
}
