// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <span>
#include <cstddef>      // size_t
#include <cstdint>      // uint8_t
#include <string_view>
#include <system_error> // error_code, error_category

#include <openssl/types.h>

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

// Transport Layer Security (TLS).
//
// A context holds the configuration that its sessions share, such as our
// certificate and the certificates that we trust, and a session is one TLS
// connection. The session doesn't do any I/O: it takes the data received
// from the peer as input and leaves the data to send to the peer as output,
// and moving the data between the session and the transport, such as a
// socket, is up to the caller. So the same session works with blocking
// sockets, with an event loop, and over any other transport.
//
namespace openssl
{
  // Side of a TLS connection.
  //
  enum class tls_role: std::uint8_t
  {
    client,
    server
  };

  // TLS protocol version.
  //
  enum class tls_version: std::uint8_t
  {
    tls1_2,
    tls1_3
  };

  // Return the category of the peer certificate verification failures. A
  // code's value is OpenSSL's verification result, such as
  // X509_V_ERR_HOSTNAME_MISMATCH, and its message is OpenSSL's description
  // of the result, such as "hostname mismatch".
  //
  LIBOPENSSL_CXX_SYMEXPORT const std::error_category&
  verify_category () noexcept;

  // Return the error, in category(), that a session operation fails with if
  // the transport ends before the peer closes the connection with TLS. Since
  // this may mean that someone cut the data short, it is a failure. Many
  // peers end the transport without closing the connection, however, so a
  // program whose protocol says where the peer's data ends, as HTTP's
  // Content-Length does, may treat it as the end of the connection once it
  // has all of the data.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::error_code
  tls_truncated () noexcept;

  // Configuration of the TLS sessions on one side of the connection.
  //
  // A client context verifies the server's certificate by default, against
  // the certificates that it trusts, which there are none of until some are
  // added (see add_trusted_certificates() and use_default_trust()). A server
  // context needs its certificate and doesn't ask the client for one unless
  // told to (see set_verify_peer()). Either side accepts TLS 1.2 and later
  // and refuses renegotiation.
  //
  // Configure the context before creating its sessions, since a session
  // copies most of the configuration when created. A configured context can
  // be shared between threads, and its sessions keep it alive, so it may be
  // destroyed before them.
  //
  // Note that the only operations on a moved-from context are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT tls_context
  {
  public:
    explicit
    tls_context (tls_role);

    tls_role
    role () const noexcept {return role_;}

    // Set the oldest protocol version to accept.
    //
    void
    set_min_version (tls_version);

    // Use the certificate chain, in PEM, with our certificate first and then
    // the intermediate certificates, if any, and the private key that
    // matches our certificate. Throw invalid_data if the chain is not valid
    // PEM certificates. Throw it as well if the key doesn't match.
    //
    void
    use_certificate (std::string_view chain, const pkey&);

    // Trust the certificates, in PEM, to verify the peer's certificate. Throw
    // invalid_data if they are not valid PEM certificates.
    //
    void
    add_trusted_certificates (std::string_view);

    // Trust the certificates that OpenSSL finds in its default locations,
    // which normally are the system's certificate store. If set, the
    // SSL_CERT_FILE and SSL_CERT_DIR environment variables name the file
    // and the directory that OpenSSL uses in their place.
    //
    // Note that OpenSSL built without default locations, as the libcrypto
    // package from cppget.org is, only finds the certificates that the
    // environment variables name.
    //
    void
    use_default_trust ();

    // Verify the peer's certificate if true and don't if false. A server
    // that verifies also requires the client to present a certificate.
    //
    void
    set_verify_peer (bool);

    // Set the application protocols that a client offers with ALPN
    // (RFC 7301) and that a server accepts, in the order of preference. A
    // server picks the first of its protocols that the client offers, and
    // fails the handshake if the client offers protocols that it doesn't
    // accept. Each protocol must be a non-empty name of at most 255 bytes.
    //
    void
    set_alpn_protocols (std::span<const std::string_view>);

    SSL_CTX*
    native_handle () const noexcept {return ctx_;}

    tls_context (tls_context&&) noexcept;
    tls_context& operator= (tls_context&&) noexcept;

    tls_context (const tls_context&) = delete;
    tls_context& operator= (const tls_context&) = delete;

    ~tls_context ();

  private:
    SSL_CTX* ctx_;
    tls_role role_;
  };

  // Status of a session operation.
  //
  enum class tls_status: std::uint8_t
  {
    complete,   // The operation completed.
    want_input, // More input from the peer is needed to proceed.
    closed,     // The peer closed the connection (read only).
    failed      // The connection failed (see tls_result::error).
  };

  // Result of a session operation.
  //
  struct tls_result
  {
    tls_status      status;
    std::size_t     size;  // Bytes transferred.
    std::error_code error; // Reason the connection failed.
  };

  // One TLS connection.
  //
  // The session keeps the data received from the peer that it hasn't used
  // yet and the data that it produced for the peer, and the caller moves
  // the data between the session and the transport. That is, push_input()
  // adds what the transport received from the peer, push_end() tells the
  // session that the transport received the end of the data, and
  // pull_output() takes what the session produced for the peer, which the
  // transport must then send.
  //
  // In between the caller runs the operations, handshake(), read(),
  // write(), and shutdown(). An operation returns want_input if it can't
  // proceed until more input is pushed, after which it must be repeated.
  // Any operation may produce output, even a read, which, for example,
  // refuses the peer's renegotiation with an alert. So after every operation
  // the caller must send all of the output before waiting for more input,
  // since otherwise the peer may wait for it as well.
  //
  // For example, the handshake over a blocking socket:
  //
  // for (tls_result r (s.handshake ());; r = s.handshake ())
  // {
  //   send (sock, s);          // Pull all of the output and send it.
  //
  //   if (r.status == tls_status::complete)
  //     break;
  //
  //   if (r.status == tls_status::failed)
  //     throw system_error (r.error, "TLS handshake failed");
  //
  //   receive (sock, s);       // Receive some data and push it.
  // }
  //
  // A connection fails if the peer's data is not valid TLS, if the peer
  // sends a fatal alert, if the peer's certificate fails verification, and
  // if the transport ends before the peer closes the connection with TLS
  // (see tls_truncated() for details). The error of a failed connection is
  // in verify_category() if the peer's certificate failed verification and
  // in category() otherwise. Once the connection fails, the only operations
  // on the session are pull_output(), which may still have the alert that
  // tells the peer about the failure, and destruction.
  //
  // Note that the only operations on a moved-from session are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT tls_session
  {
  public:
    // Create a session with the context. For a client, the host is the
    // server's DNS name, which the client sends in the SNI extension and
    // which the server's certificate must match if verified. An IP address
    // is matched the same way but not sent, since SNI only takes names. An
    // empty host is not sent and not matched.
    //
    explicit
    tls_session (const tls_context&, std::string_view host = {});

    // Add the data received from the peer. Throw std::bad_alloc if out of
    // memory.
    //
    void
    push_input (std::string_view);

    // Tell the session that the transport received the end of the data,
    // after which no more input may be pushed.
    //
    void
    push_end () noexcept;

    // Return the size of the output that the session has for the peer.
    //
    std::size_t
    output_size () const noexcept;

    // Move up to out.size() bytes of the output into the buffer and return
    // the number of bytes moved.
    //
    std::size_t
    pull_output (std::span<char> out) noexcept;

    // Perform the handshake. Once complete, it may not be performed again.
    //
    tls_result
    handshake ();

    // Return true if the handshake is complete.
    //
    bool
    handshake_complete () const noexcept;

    // Read up to out.size() bytes of the peer's data, which must be at least
    // one, and return the number of bytes read in the result. Return closed
    // once the peer closes the connection. The handshake must be complete.
    //
    tls_result
    read (std::span<char> out);

    // Write the data, which must not be empty, and return its size in the
    // result. The handshake must be complete.
    //
    // Note that the data is sent in whole: a write never completes partly.
    //
    tls_result
    write (std::string_view);

    // Close the connection with TLS, telling the peer that our data ended,
    // and complete once the peer does the same. The first call
    // sends the notification, so a caller that doesn't need the peer's may
    // stop waiting once the output is sent. The handshake must be complete.
    //
    tls_result
    shutdown ();

    // Return the application protocol that the handshake selected with ALPN
    // (see tls_context::set_alpn_protocols()). If it selected none, return an
    // empty view.
    //
    std::string_view
    alpn_protocol () const noexcept;

    SSL*
    native_handle () const noexcept {return ssl_;}

    tls_session (tls_session&&) noexcept;
    tls_session& operator= (tls_session&&) noexcept;

    tls_session (const tls_session&) = delete;
    tls_session& operator= (const tls_session&) = delete;

    ~tls_session ();

  private:
    // Return the result of the operation's OpenSSL function that returned
    // r, with the number of bytes that it transferred, if any.
    //
    tls_result
    result (int r, std::size_t n);

  private:
    SSL* ssl_;
    BIO* input_;  // The peer's data that the session hasn't used yet.
    BIO* output_; // The session's data for the peer.
    bool ended_;  // The end of the peer's data was pushed.
    bool failed_;
  };
}
