#ifndef TLS_STREAM_SHIM_H
#define TLS_STREAM_SHIM_H

#include <lean/lean.h>

enum tls_status { TLS_DONE, TLS_WANT_READ, TLS_WANT_WRITE, TLS_CLEAN_EOF, TLS_SHUTDOWN_SENT };

/* Failures are raised as IO.Error.otherError. The low byte of its code is the kind; for
   TLS_FAIL_VERIFY the bits above hold the X509_V_* verification result. The details are
   the failure summary, if any, then the OpenSSL reasons, separated by ": ".
   TLS_FAIL_CLOSED is raised for a call on a handle after tls_stream_dispose. */
enum tls_failure {
    TLS_FAIL_PROTOCOL = 1,
    TLS_FAIL_VERIFY,
    TLS_FAIL_TRUNCATED,
    TLS_FAIL_ARGUMENT,
    TLS_FAIL_TRUST,
    TLS_FAIL_INTERNAL,
    TLS_FAIL_CLOSED
};

/* Object arguments are borrowed. Return values are owned Lean IO results. */
LEAN_EXPORT lean_obj_res tls_stream_create(b_lean_obj_arg identity, uint8_t is_ip,
                                          b_lean_obj_arg ca_file);
LEAN_EXPORT lean_obj_res tls_stream_handshake(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res tls_stream_read(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res tls_stream_write(b_lean_obj_arg handle, b_lean_obj_arg bytes,
                                         size_t offset);
LEAN_EXPORT lean_obj_res tls_stream_shutdown(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res tls_stream_feed(b_lean_obj_arg handle, b_lean_obj_arg bytes,
                                        size_t offset);
LEAN_EXPORT lean_obj_res tls_stream_drain(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res tls_stream_end_input(b_lean_obj_arg handle);
LEAN_EXPORT lean_obj_res tls_stream_dispose(b_lean_obj_arg handle);

#endif
