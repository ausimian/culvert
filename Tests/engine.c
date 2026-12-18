/* Drive the real client shim and an OpenSSL server entirely in memory. */
/* Expose setenv and chmod under -std=c11. */
#if defined(__linux__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "../native/culvert_shim.h"

#include <assert.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

/* When nonnegative, the number of OpenSSL allocations to allow before one fails. */
static long countdown = -1;

static int fail_allocation(void)
{
    return countdown >= 0 && countdown-- == 0;
}

static void *test_malloc(size_t size, const char *file, int line)
{
    (void)file;
    (void)line;
    return fail_allocation() ? NULL : malloc(size);
}

/* Whether the allocation that failed was a realloc. */
static int realloc_failed;

static void *test_realloc(void *data, size_t size, const char *file, int line)
{
    (void)file;
    (void)line;
    if (size == 0) {
        free(data);
        return NULL;
    }
    if (fail_allocation()) {
        realloc_failed = 1;
        return NULL;
    }
    return realloc(data, size);
}

static void test_free(void *data, const char *file, int line)
{
    (void)file;
    (void)line;
    free(data);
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
        lean_object *bytes = take(culvert_drain(client));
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
        assert(lean_unbox(take(culvert_feed(client, bytes, 0))) == count);
        lean_dec(bytes);
    }
}

static int handshake(lean_object *client, SSL *server, BIO *network)
{
    int client_done = 0, server_done = 0;
    for (unsigned i = 0; i < 32 && !(client_done && server_done); ++i) {
        if (!client_done) {
            ERR_raise(ERR_LIB_USER, 1);
            lean_object *result = culvert_handshake(client);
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
    lean_object *step = take(culvert_write(client, bytes, 0));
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

    step = take(culvert_read(client));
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
        assert(status(culvert_read(client)) == TLS_CLEAN_EOF);
        assert(status(culvert_shutdown(client)) == TLS_DONE);
        client_to_server(client, network);
        assert(SSL_shutdown(server) == 1);
    }

    assert(culvert_dispose(client) == lean_box(0));
    assert(culvert_dispose(client) == lean_box(0));
    lean_dec(client);
    SSL_free(server);
    BIO_free(network);
}

/* The kind of failure the shim raised. */
static enum tls_failure failure_kind(lean_object *result)
{
    assert(lean_io_result_is_error(result));
    lean_object *error = lean_io_result_get_error(result);
    lean_object *other = lean_mk_io_error_other_error(0, lean_mk_string(""));
    assert(lean_ptr_tag(error) == lean_ptr_tag(other));
    lean_dec(other);
    return (enum tls_failure)(lean_ctor_get_uint32(error, sizeof(void *)) & 0xFF);
}

/* Every entry point that takes a handle refuses one that has been disposed, rather than
   use the freed session. */
static void use_after_dispose(lean_object *client)
{
    lean_object *bytes = array((const unsigned char *)"x", 1);
    lean_object *results[] = {
        culvert_handshake(client), culvert_read(client), culvert_write(client, bytes, 0),
        culvert_shutdown(client), culvert_feed(client, bytes, 0), culvert_drain(client),
        culvert_end_input(client), culvert_use_credential(client, bytes, bytes),
        culvert_limit_tls12(client), culvert_take_input(client),
    };
    for (size_t i = 0; i < sizeof(results) / sizeof(results[0]); ++i) {
        assert(failure_kind(results[i]) == TLS_FAIL_CLOSED);
        lean_dec(results[i]);
    }
    lean_dec(bytes);
}

/* The arguments of a session to create: pinned when `pinned` is set. */
struct session_args {
    lean_object *identity;
    uint8_t is_ip;
    lean_object *ca;
    lean_object *pinned;
};

static lean_object *create(const struct session_args *args)
{
    return args->pinned ? culvert_create_pinned(args->pinned)
                        : culvert_create(args->identity, args->is_ip, args->ca);
}

/* Fail each OpenSSL allocation in turn while creating a session. None of them is the
   caller's fault, so each must be reported as internal. */
static void allocation_failures(const struct session_args *args)
{
    for (long n = 0;; ++n) {
        assert(n < 100000);
        countdown = n;
        lean_object *result = create(args);
        int failed = countdown < 0;
        countdown = -1;
        /* OpenSSL survives some failed allocations. */
        if (lean_io_result_is_ok(result)) {
            lean_object *client = take(result);
            assert(culvert_dispose(client) == lean_box(0));
            lean_dec(client);
        } else {
            assert(failed && failure_kind(result) == TLS_FAIL_INTERNAL);
            lean_dec(result);
        }
        if (!failed)
            return;
    }
}

/* Whether `result` failed with `text` in its details. */
static int failure_mentions(lean_object *result, const char *text)
{
    lean_object *error = lean_io_result_get_error(result);
    return strstr(lean_string_cstr(lean_ctor_get(error, 0)), text) != NULL;
}

/* Fail each OpenSSL allocation in turn while adding a credential to a new session. A failure
   is internal, except that OpenSSL decodes a certificate's public key lazily, when its size
   is checked, and reports a failed allocation there as a decode error or as unknown security
   bits, either followed by "ee key too small". A malformed key raises the same errors, so
   those stay argument failures. */
static void credential_allocation_failures(lean_object *host, lean_object *ca,
                                           lean_object *certificate, lean_object *key)
{
    for (long n = 0;; ++n) {
        assert(n < 100000);
        lean_object *client = take(culvert_create(host, 0, ca));
        countdown = n;
        lean_object *result = culvert_use_credential(client, certificate, key);
        int failed = countdown < 0;
        countdown = -1;
        if (lean_io_result_is_ok(result))
            lean_dec(result);
        else {
            enum tls_failure kind = failure_kind(result);
            int lazy_key = failure_mentions(result, "ee key too small") &&
                           (failure_mentions(result, "decode error") ||
                            failure_mentions(result, "unknown security bits"));
            assert(failed && (kind == TLS_FAIL_INTERNAL || (lazy_key && kind == TLS_FAIL_ARGUMENT)));
            lean_dec(result);
        }
        assert(culvert_dispose(client) == lean_box(0));
        lean_dec(client);
        if (!failed)
            return;
    }
}

/* The contents of the file at `path`, as a ByteArray. */
static lean_object *read_file(const char *path)
{
    static unsigned char contents[65536];
    FILE *file = fopen(path, "rb");
    size_t size = file ? fread(contents, 1, sizeof(contents), file) : 0;
    assert(file && size > 0 && size < sizeof(contents) && fclose(file) == 0);
    return array(contents, size);
}

/* Replace the file at `path` with `size` bytes of `data`. The new inode misses the cache. */
static void write_file(const char *path, const void *data, size_t size)
{
    char temporary[4096];
    assert(snprintf(temporary, sizeof(temporary), "%s.new", path) < (int)sizeof(temporary));
    FILE *file = fopen(temporary, "wb");
    assert(file && fwrite(data, 1, size, file) == size && fclose(file) == 0);
    assert(rename(temporary, path) == 0);
}

/* Fail each OpenSSL allocation in turn while loading `bundle` from a cold cache, through
   `trust`: the bundle's path, or the system store when SSL_CERT_FILE names the bundle. A
   failure is internal, except that OpenSSL before 3.6 does not report a failed realloc, which
   then leaves a PEM bundle's failure as trustStore. A failed load is not cached, so the next
   session trusts the server. */
static void trust_allocation_failures(lean_object *host, lean_object *trust, const char *bundle,
                                      SSL_CTX *server)
{
    FILE *file = fopen(bundle, "rb");
    static char contents[65536];
    size_t size = file ? fread(contents, 1, sizeof(contents), file) : 0;
    assert(file && size > 0 && size < sizeof(contents) && fclose(file) == 0);
    int silent_realloc = OpenSSL_version_num() < 0x30600000L && lean_string_size(trust) > 1;
    for (long n = 0;; ++n) {
        assert(n < 100000);
        write_file(bundle, contents, size);
        countdown = n;
        realloc_failed = 0;
        lean_object *result = culvert_create(host, 0, trust);
        int failed = countdown < 0;
        countdown = -1;
        /* OpenSSL survives some failed allocations. */
        if (lean_io_result_is_ok(result)) {
            lean_object *client = take(result);
            assert(culvert_dispose(client) == lean_box(0));
            lean_dec(client);
        } else {
            enum tls_failure kind = failure_kind(result);
            assert(failed && (kind == TLS_FAIL_INTERNAL ||
                              (silent_realloc && realloc_failed && kind == TLS_FAIL_TRUST)));
            lean_dec(result);
            exchange(take(culvert_create(host, 0, trust)), server, 1);
        }
        if (!failed)
            return;
    }
}

/* A bad bundle is a trust-store failure. As the system store it is accepted, as OpenSSL
   accepts it, but not cached. */
static void bad_bundle(lean_object *host, lean_object *system, const char *path)
{
    lean_object *trust = lean_mk_string(path);
    lean_object *result = culvert_create(host, 0, trust);
    assert(failure_kind(result) == TLS_FAIL_TRUST);
    lean_dec(result);
    lean_dec(trust);

    assert(setenv("SSL_CERT_FILE", path, 1) == 0);
    for (unsigned i = 0; i < 2; ++i) {
        unsigned before = system_loads;
        lean_object *client = take(culvert_create(host, 0, system));
        assert(system_loads == before + 1);
        assert(culvert_dispose(client) == lean_box(0));
        lean_dec(client);
    }
}

/* Report the OpenSSL headers and library in use, and fail unless their major versions agree
   with each other and with CULVERT_TEST_OPENSSL_MAJOR when it is set. CI sets it so that a leg
   cannot silently build against another OpenSSL. */
static void check_openssl_version(void)
{
    unsigned header = OPENSSL_VERSION_MAJOR, library = OPENSSL_version_major();
    printf("OpenSSL headers: %s; library: %s\n", OPENSSL_VERSION_TEXT,
           OpenSSL_version(OPENSSL_VERSION));
    fflush(stdout);
    if (header != library) {
        fprintf(stderr, "OpenSSL headers are major version %u but the library is %u\n", header,
                library);
        exit(1);
    }
    const char *expected = getenv("CULVERT_TEST_OPENSSL_MAJOR");
    if (expected && *expected) {
        char *end;
        unsigned long major = strtoul(expected, &end, 10);
        if (*end != '\0' || major != library) {
            fprintf(stderr, "expected OpenSSL major version %s but the library is %u\n",
                    expected, library);
            exit(1);
        }
    }
}

int main(int argc, char **argv)
{
    assert(argc == 6);
    /* This must precede OpenSSL's first allocation. */
    assert(CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free) == 1);
    check_openssl_version();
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
    exchange(take(culvert_create(host, 0, ca)), ctx, 1);
    exchange(take(culvert_create(host, 0, system)), ctx, 1);
    exchange(take(culvert_create(host, 0, other_ca)), ctx, 0);
    exchange(take(culvert_create(host, 0, ca)), ctx, 1);
    exchange(take(culvert_create(host, 0, system)), ctx, 1);
    assert(pem_loads == 2 && system_loads == 1);

    /* The CA file is cached, so only the session itself allocates. */
    lean_object *ip = lean_mk_string("127.0.0.1");
    allocation_failures(&(struct session_args){.identity = host, .ca = ca});
    allocation_failures(&(struct session_args){.identity = ip, .is_ip = 1, .ca = ca});
    lean_dec(ip);
    assert(pem_loads == 2);

    /* Pinning the server's own certificate needs no trust store, and loads none. A pin
       creates a context of its own, and parsing it is not the caller's fault either. */
    lean_object *pin = read_file(argv[2]);
    exchange(take(culvert_create_pinned(pin)), ctx, 1);
    allocation_failures(&(struct session_args){.pinned = pin});
    assert(pem_loads == 2 && system_loads == 1);

    /* A credential is presented only on request, so this server, which asks for none, still
       completes the handshake. Parsing it is not the caller's fault on allocation failure. */
    lean_object *key = read_file(argv[3]);
    lean_object *presenting = take(culvert_create(host, 0, ca));
    lean_dec(take(culvert_use_credential(presenting, pin, key)));
    exchange(presenting, ctx, 1);
    credential_allocation_failures(host, ca, pin, key);
    lean_dec(key);
    lean_dec(pin);

    lean_object *client = take(culvert_create(host, 0, ca));
    assert(culvert_dispose(client) == lean_box(0));
    use_after_dispose(client);
    lean_dec(client);

    assert(remove(argv[1]) == 0);
    lean_object *missing = culvert_create(host, 0, ca);
    assert(failure_kind(missing) == TLS_FAIL_TRUST);
    lean_dec(missing);
    assert(rename(argv[4], argv[1]) == 0);
    exchange(take(culvert_create(host, 0, ca)), ctx, 0);
    exchange(take(culvert_create(host, 0, system)), ctx, 0);
    assert(system_loads == 2);

    /* Load a bundle through a path, then as the system store with a CA directory. */
    const char *bundle_path = argv[5];
    lean_object *bundle = lean_mk_string(bundle_path);
    trust_allocation_failures(host, bundle, bundle_path, ctx);
    lean_dec(bundle);
    char directory[4096];
    const char *slash = strrchr(bundle_path, '/');
    assert(slash && (size_t)(slash - bundle_path) < sizeof(directory));
    memcpy(directory, bundle_path, (size_t)(slash - bundle_path));
    directory[slash - bundle_path] = '\0';
    assert(setenv("SSL_CERT_FILE", bundle_path, 1) == 0 && setenv("SSL_CERT_DIR", directory, 1) == 0);
    trust_allocation_failures(host, system, bundle_path, ctx);

    static const char *const bad[] = {
        "",
        "not a certificate\n",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nMIIB\n",
    };
    char bad_path[4096];
    assert(snprintf(bad_path, sizeof(bad_path), "%s/bad.pem", directory) < (int)sizeof(bad_path));
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        write_file(bad_path, bad[i], strlen(bad[i]));
        bad_bundle(host, system, bad_path);
    }
    /* Root can read any file. */
    if (geteuid() != 0) {
        assert(chmod(bad_path, 0) == 0);
        bad_bundle(host, system, bad_path);
    }
    assert(remove(bad_path) == 0);
    bad_bundle(host, system, bad_path);

    lean_dec(host);
    lean_dec(system);
    lean_dec(ca);
    lean_dec(other_ca);
    SSL_CTX_free(ctx);
    return 0;
}
