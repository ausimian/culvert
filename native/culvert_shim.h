#ifndef CULVERT_SHIM_H
#define CULVERT_SHIM_H

#include <lean/lean.h>

enum tls_status { TLS_DONE, TLS_WANT_READ, TLS_WANT_WRITE, TLS_CLEAN_EOF, TLS_SHUTDOWN_SENT };

/* Failures are raised as IO.Error.otherError. The low byte of its code is the kind; for
   TLS_FAIL_VERIFY the bits above hold the X509_V_* verification result. The details are
   the failure summary, if any, then the OpenSSL reasons, separated by ": ".
   TLS_FAIL_CLOSED is raised for a call on a handle after culvert_dispose. */
enum tls_failure {
    TLS_FAIL_PROTOCOL = 1,
    TLS_FAIL_VERIFY,
    TLS_FAIL_TRUNCATED,
    TLS_FAIL_ARGUMENT,
    TLS_FAIL_TRUST,
    TLS_FAIL_INTERNAL,
    TLS_FAIL_CLOSED
};

/* Object arguments are borrowed. Return values are owned Lean IO results, except
   culvert_dispose, which implements BaseIO Unit and returns lean_box(0) directly. */
LEAN_EXPORT lean_obj_res culvert_create(b_lean_obj_arg identity, uint8_t is_ip,
                                          b_lean_obj_arg ca_file);
/* A session that accepts only a server certificate whose DER encoding equals `certificate`,
   a ByteArray holding one certificate in PEM or DER. */
LEAN_EXPORT lean_obj_res culvert_create_pinned(b_lean_obj_arg certificate);
/* Present `certificate`, PEM optionally followed by intermediates, and its PEM `key` if
   the server requests a client certificate. Implements IO Unit. Call before the handshake. */
LEAN_EXPORT lean_obj_res culvert_use_credential(b_lean_obj_arg handle, b_lean_obj_arg certificate,
                                                  b_lean_obj_arg key);
LEAN_EXPORT lean_obj_res culvert_is_numeric_host(b_lean_obj_arg host);
LEAN_EXPORT lean_obj_res culvert_handshake(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res culvert_read(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res culvert_write(b_lean_obj_arg handle, b_lean_obj_arg bytes,
                                         size_t offset);
LEAN_EXPORT lean_obj_res culvert_shutdown(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res culvert_feed(b_lean_obj_arg handle, b_lean_obj_arg bytes,
                                        size_t offset);
LEAN_EXPORT lean_obj_res culvert_drain(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res culvert_end_input(b_lean_obj_arg handle);
/* Limit the session to TLS 1.2 at most. Implements IO Unit. Call before the handshake. */
LEAN_EXPORT lean_obj_res culvert_limit_tls12(b_lean_obj_arg handle);
/* Take the input fed to the session that it has not read, as a ByteArray. */
LEAN_EXPORT lean_obj_res culvert_take_input(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res culvert_dispose(b_lean_obj_arg handle);

#endif
