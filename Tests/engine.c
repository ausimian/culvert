/* Drive the real client shim and an OpenSSL server entirely in memory. */
#include "../native/tls_shim.h"

#include <assert.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

extern void lean_initialize_runtime_module(void);

static unsigned pem_loads, system_loads;

int count_pem_load(SSL_CTX *ctx, const char *file, const char *directory)
{
    ++pem_loads;
    return SSL_CTX_load_verify_locations(ctx, file, directory);
}

int count_system_load(SSL_CTX *ctx)
{
    ++system_loads;
    return SSL_CTX_set_default_verify_paths(ctx);
}

static lean_object *take(lean_object *result)
{
    if (lean_io_result_is_error(result))
        lean_io_result_show_error(result);
    assert(lean_io_result_is_ok(result));
    return lean_io_result_take_value(result);
}

static enum tls_status status(lean_object *result)
{
    lean_object *step = take(result);
    enum tls_status value = (enum tls_status)lean_unbox(lean_ctor_get(step, 0));
    lean_dec(step);
    return value;
}

static lean_object *array(const unsigned char *data, size_t size)
{
    lean_object *out = lean_alloc_sarray(1, size, size);
    memcpy(lean_sarray_cptr(out), data, size);
    return out;
}

static size_t client_to_server(lean_object *client, BIO *network)
{
    size_t drains = 0;
    for (;;) {
        lean_object *bytes = take(tls_stream_drain(client));
        size_t size = lean_sarray_size(bytes);
        if (size == 0) {
            lean_dec(bytes);
            return drains;
        }
        ++drains;
        for (size_t offset = 0; offset < size;) {
            size_t count = size - offset;
            if (count > 17)
                count = 17;
            size_t written;
            assert(BIO_write_ex(network, lean_sarray_cptr(bytes) + offset, count, &written) == 1);
            assert(written == count);
            offset += written;
        }
        lean_dec(bytes);
    }
}

static void server_to_client(lean_object *client, BIO *network)
{
    while (BIO_ctrl_pending(network)) {
        unsigned char data[23];
        size_t count;
        assert(BIO_read_ex(network, data, sizeof(data), &count) == 1);
        lean_object *bytes = array(data, count);
        assert(lean_unbox(take(tls_stream_feed(client, bytes, 0))) == count);
        lean_dec(bytes);
    }
}

static int handshake(lean_object *client, SSL *server, BIO *network)
{
    int client_done = 0, server_done = 0;
    for (unsigned i = 0; i < 32 && !(client_done && server_done); ++i) {
        if (!client_done) {
            ERR_raise(ERR_LIB_USER, 1);
            lean_object *result = tls_stream_handshake(client);
            if (lean_io_result_is_error(result)) {
                lean_dec(result);
                client_to_server(client, network);
                ERR_clear_error();
                int rc = SSL_do_handshake(server);
                assert(rc <= 0 && SSL_get_error(server, rc) == SSL_ERROR_SSL);
                assert(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_TLSV1_ALERT_UNKNOWN_CA);
                ERR_clear_error();
                return 0;
            }
            enum tls_status step = status(result);
            assert(ERR_peek_error() == 0);
            assert(step == TLS_DONE || step == TLS_WANT_READ);
            client_done = step == TLS_DONE;
        }
        client_to_server(client, network);
        if (!server_done) {
            ERR_clear_error();
            int rc = SSL_do_handshake(server);
            assert(rc == 1 || SSL_get_error(server, rc) == SSL_ERROR_WANT_READ);
            server_done = rc == 1;
        }
        server_to_client(client, network);
    }
    assert(client_done && server_done);
    return 1;
}

static void round_trip(lean_object *client, SSL *server, BIO *network)
{
    const unsigned char payload[16384] = "memory BIO";
    lean_object *bytes = array(payload, sizeof(payload));
    lean_object *step = take(tls_stream_write(client, bytes, 0));
    assert(lean_unbox(lean_ctor_get(step, 0)) == TLS_DONE);
    assert(lean_unbox(lean_ctor_get(step, 1)) == sizeof(payload));
    lean_dec(step);
    lean_dec(bytes);
    assert(client_to_server(client, network) == 1);

    size_t count;
    unsigned char received[sizeof(payload)];
    assert(SSL_read_ex(server, received, sizeof(received), &count) == 1);
    assert(count == sizeof(payload) && memcmp(received, payload, count) == 0);
    assert(SSL_write_ex(server, received, count, &count) == 1);
    server_to_client(client, network);

    step = take(tls_stream_read(client));
    assert(lean_unbox(lean_ctor_get(step, 0)) == TLS_DONE);
    bytes = lean_ctor_get(step, 2);
    assert(lean_sarray_size(bytes) == sizeof(payload));
    assert(memcmp(lean_sarray_cptr(bytes), payload, sizeof(payload)) == 0);
    lean_dec(step);
}

static void exchange(lean_object *client, SSL_CTX *ctx, int trusted)
{
    SSL *server = SSL_new(ctx);
    assert(server);
    BIO *ssl_bio = NULL, *network = NULL;
    assert(BIO_new_bio_pair(&ssl_bio, 65536, &network, 65536) == 1);
    SSL_set_bio(server, ssl_bio, ssl_bio);
    SSL_set_accept_state(server);

    assert(handshake(client, server, network) == trusted);
    if (trusted) {
        round_trip(client, server, network);
        assert(SSL_shutdown(server) == 0);
        server_to_client(client, network);
        assert(status(tls_stream_read(client)) == TLS_CLEAN_EOF);
        assert(status(tls_stream_shutdown(client)) == TLS_DONE);
        client_to_server(client, network);
        assert(SSL_shutdown(server) == 1);
    }

    lean_dec(take(tls_stream_dispose(client)));
    lean_dec(take(tls_stream_dispose(client)));
    lean_dec(client);
    SSL_free(server);
    BIO_free(network);
}

int main(int argc, char **argv)
{
    assert(argc == 5);
    lean_initialize_runtime_module();
    lean_io_mark_end_initialization();

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    assert(ctx);
    assert(SSL_CTX_use_certificate_chain_file(ctx, argv[2]) == 1);
    assert(SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) == 1);

    lean_object *host = lean_mk_string("localhost");
    lean_object *system = lean_mk_string("");
    lean_object *ca = lean_mk_string(argv[1]);
    lean_object *other_ca = lean_mk_string(argv[4]);
    exchange(take(tls_stream_create(host, 0, ca)), ctx, 1);
    exchange(take(tls_stream_create(host, 0, system)), ctx, 1);
    exchange(take(tls_stream_create(host, 0, other_ca)), ctx, 0);
    exchange(take(tls_stream_create(host, 0, ca)), ctx, 1);
    exchange(take(tls_stream_create(host, 0, system)), ctx, 1);
    assert(pem_loads == 2 && system_loads == 1);

    assert(remove(argv[1]) == 0);
    lean_object *missing = tls_stream_create(host, 0, ca);
    assert(lean_io_result_is_error(missing));
    lean_dec(missing);
    assert(rename(argv[4], argv[1]) == 0);
    exchange(take(tls_stream_create(host, 0, ca)), ctx, 0);
    exchange(take(tls_stream_create(host, 0, system)), ctx, 0);
    assert(system_loads == 2);

    lean_dec(host);
    lean_dec(system);
    lean_dec(ca);
    lean_dec(other_ca);
    SSL_CTX_free(ctx);
    return 0;
}
