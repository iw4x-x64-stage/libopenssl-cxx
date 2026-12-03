// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/tls.hxx>

#include <limits>    // numeric_limits
#include <memory>    // unique_ptr
#include <string>
#include <vector>
#include <utility>   // exchange()
#include <algorithm> // min()

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    // Largest part of the data that we pass to OpenSSL at once, which takes
    // the sizes as int.
    //
    constexpr size_t max_part (size_t (1) << 30);

    class openssl_verify_category: public error_category
    {
    public:
      virtual const char*
      name () const noexcept override
      {
        return "openssl-verify";
      }

      virtual string
      message (int c) const override
      {
        return X509_verify_cert_error_string (c);
      }
    };

    struct x509_deleter
    {
      void
      operator() (X509* x) const noexcept {X509_free (x);}
    };

    using x509 = unique_ptr<X509, x509_deleter>;

    struct bio_deleter
    {
      void
      operator() (BIO* b) const noexcept {BIO_free (b);}
    };

    using bio = unique_ptr<BIO, bio_deleter>;

    struct ssl_ctx_deleter
    {
      void
      operator() (SSL_CTX* c) const noexcept {SSL_CTX_free (c);}
    };

    using ssl_ctx = unique_ptr<SSL_CTX, ssl_ctx_deleter>;

    struct ssl_deleter
    {
      void
      operator() (SSL* s) const noexcept {SSL_free (s);}
    };

    using ssl = unique_ptr<SSL, ssl_deleter>;

    // Return the PEM certificates, of which there must be at least one.
    // Throw invalid_data if they are not valid.
    //
    // Note that, as with other PEM readers, the text outside the BEGIN and
    // END lines is skipped, which lets a file describe its certificates.
    //
    vector<x509>
    read_certificates (string_view pem)
    {
      if (pem.size () > static_cast<size_t> (numeric_limits<int>::max ()))
        throw invalid_data ("PEM certificates of {} bytes are too large",
                            pem.size ());

      bio b (BIO_new_mem_buf (bytes (pem), static_cast<int> (pem.size ())));

      if (b == nullptr)
        throw_error ("unable to read certificates");

      vector<x509> r;
      for (;;)
      {
        x509 x (PEM_read_bio_X509 (b.get (), nullptr, nullptr, nullptr));

        if (x == nullptr)
        {
          // The reader fails with no start line once no certificates are
          // left, which is only the end for the second and later ones.
          //
          const unsigned long e (ERR_peek_last_error ());

          if (!r.empty ()                       &&
              ERR_GET_LIB (e) == ERR_LIB_PEM    &&
              ERR_GET_REASON (e) == PEM_R_NO_START_LINE)
          {
            ERR_clear_error ();
            break;
          }

          throw_if_out_of_memory ();

          const error_code c (last_error ());
          throw invalid_data ("invalid PEM certificate: {}", c.message ());
        }

        r.push_back (move (x));
      }

      return r;
    }

    // The server keeps its ALPN protocols, in the wire format, in its
    // context's extra data, which OpenSSL frees with the context. So the
    // protocols stay alive as long as the sessions that select from them.
    //
    void
    free_alpn (void*, void* p, CRYPTO_EX_DATA*, int, long, void*) noexcept
    {
      delete static_cast<string*> (p);
    }

    // Return the index of the protocols in the extra data.
    //
    int
    alpn_index ()
    {
      static const int r (
        SSL_CTX_get_ex_new_index (0, nullptr, nullptr, nullptr, free_alpn));

      if (r < 0)
        throw_error ("unable to allocate TLS context data index");

      return r;
    }

    // Return the length of the wire format protocol at the position.
    //
    size_t
    alpn_size (string_view w, size_t i) noexcept
    {
      return 1 + static_cast<unsigned char> (w[i]);
    }

    // Select the first of the server's protocols, which come as the
    // argument, that the client offers, both in the wire format (a length
    // byte before each protocol).
    //
    int
    select_alpn (SSL*,
                 const unsigned char** out, unsigned char* out_size,
                 const unsigned char* in, unsigned int in_size,
                 void* arg) noexcept
    {
      const string& server (*static_cast<const string*> (arg));

      if (server.empty ())
        return SSL_TLSEXT_ERR_NOACK;

      const string_view client (reinterpret_cast<const char*> (in), in_size);

      for (size_t i (0); i < server.size (); i += alpn_size (server, i))
      {
        const string_view p (
          string_view (server).substr (i, alpn_size (server, i)));

        // Match the protocol with its length byte so that a protocol never
        // matches the end of another.
        //
        for (size_t j (0); j < client.size (); j += alpn_size (client, j))
        {
          if (client.substr (j, p.size ()) == p)
          {
            *out = in + j + 1;
            *out_size = static_cast<unsigned char> (p.size () - 1);
            return SSL_TLSEXT_ERR_OK;
          }
        }
      }

      // RFC 7301, 3.2: the server responds with the no_application_protocol
      // alert if it supports none of the client's protocols.
      //
      return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
  }

  const error_category&
  verify_category () noexcept
  {
    static const openssl_verify_category r;
    return r;
  }

  error_code
  tls_truncated () noexcept
  {
    return error_code (
      static_cast<int> (
        ERR_PACK (ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING)),
      category ());
  }

  // tls_context
  //
  tls_context::
  tls_context (tls_role r)
    : ctx_ (SSL_CTX_new (r == tls_role::client
                         ? TLS_client_method ()
                         : TLS_server_method ())),
      role_ (r)
  {
    if (ctx_ == nullptr)
      throw_error ("unable to create TLS context");

    // From here on the destructor doesn't run if we throw, so free the
    // context ourselves.
    //
    ssl_ctx g (ctx_);

    if (SSL_CTX_set_min_proto_version (ctx_, TLS1_2_VERSION) != 1)
      throw_error ("unable to set minimum TLS version");

    SSL_CTX_set_options (ctx_, SSL_OP_NO_RENEGOTIATION);

    if (r == tls_role::client)
      SSL_CTX_set_verify (ctx_, SSL_VERIFY_PEER, nullptr);
    else
    {
      // A server that verifies its clients fails the handshake of a client
      // that resumes its session, unless the session cache has a context
      // identifier, which ties a session to the configuration that verified
      // it. So we set one even if the server doesn't verify yet.
      //
      static const unsigned char id[] = "libopenssl-cxx";

      if (SSL_CTX_set_session_id_context (ctx_, id, sizeof (id) - 1) != 1)
        throw_error ("unable to set TLS session context identifier");
    }

    g.release ();
  }

  void tls_context::
  set_min_version (tls_version v)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    if (SSL_CTX_set_min_proto_version (
          ctx_,
          v == tls_version::tls1_2 ? TLS1_2_VERSION : TLS1_3_VERSION) != 1)
      throw_error ("unable to set minimum TLS version");
  }

  void tls_context::
  use_certificate (string_view chain, const pkey& k)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.has_private ());

    vector<x509> cs (read_certificates (chain));

    if (SSL_CTX_use_certificate (ctx_, cs.front ().get ()) != 1)
    {
      throw_if_out_of_memory ();

      const error_code e (last_error ());
      throw invalid_data ("invalid certificate: {}", e.message ());
    }

    if (SSL_CTX_clear_chain_certs (ctx_) != 1)
      throw_error ("unable to clear certificate chain");

    for (size_t i (1); i != cs.size (); ++i)
    {
      if (SSL_CTX_add1_chain_cert (ctx_, cs[i].get ()) != 1)
        throw_error ("unable to add chain certificate");
    }

    // OpenSSL checks that the key matches the certificate.
    //
    if (SSL_CTX_use_PrivateKey (ctx_, k.native_handle ()) != 1)
    {
      throw_if_out_of_memory ();

      const error_code e (last_error ());
      throw invalid_data ("private key doesn't match certificate: {}",
                          e.message ());
    }
  }

  void tls_context::
  add_trusted_certificates (string_view pem)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    X509_STORE* s (SSL_CTX_get_cert_store (ctx_));

    for (const x509& x: read_certificates (pem))
    {
      if (X509_STORE_add_cert (s, x.get ()) != 1)
        throw_error ("unable to add trusted certificate");
    }
  }

  void tls_context::
  use_default_trust ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    if (SSL_CTX_set_default_verify_paths (ctx_) != 1)
      throw_error ("unable to load default trusted certificates");
  }

  void tls_context::
  set_verify_peer (bool v)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    const int m (!v
                 ? SSL_VERIFY_NONE
                 : role_ == tls_role::client
                 ? SSL_VERIFY_PEER
                 : SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT);

    SSL_CTX_set_verify (ctx_, m, nullptr);
  }

  void tls_context::
  set_alpn_protocols (span<const string_view> ps)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    // Encode the protocols in the wire format, each after its length byte.
    //
    string w;
    for (string_view p: ps)
    {
      LIBOPENSSL_CXX_PRE (!p.empty () && p.size () <= 255);

      w += static_cast<char> (p.size ());
      w += p;
    }

    if (role_ == tls_role::client)
    {
      // Note that, unlike most OpenSSL functions, this one returns 0 on
      // success.
      //
      if (SSL_CTX_set_alpn_protos (ctx_,
                                   bytes (w),
                                   static_cast<unsigned int> (w.size ())) != 0)
        throw_error ("unable to set ALPN protocols");

      return;
    }

    // Replace the protocols set before, if any, and only free them once the
    // context no longer refers to them.
    //
    const int i (alpn_index ());

    unique_ptr<string> p (new string (move (w)));
    unique_ptr<string> o (
      static_cast<string*> (SSL_CTX_get_ex_data (ctx_, i)));

    if (SSL_CTX_set_ex_data (ctx_, i, p.get ()) != 1)
    {
      o.release (); // Still in the context.
      throw_error ("unable to set ALPN protocols");
    }

    SSL_CTX_set_alpn_select_cb (ctx_, select_alpn, p.release ());
  }

  tls_context::
  tls_context (tls_context&& c) noexcept
    : ctx_ (exchange (c.ctx_, nullptr)), role_ (c.role_)
  {
  }

  tls_context& tls_context::
  operator= (tls_context&& c) noexcept
  {
    if (this != &c)
    {
      SSL_CTX_free (ctx_);
      ctx_  = exchange (c.ctx_, nullptr);
      role_ = c.role_;
    }

    return *this;
  }

  tls_context::
  ~tls_context ()
  {
    SSL_CTX_free (ctx_);
  }

  // tls_session
  //
  tls_session::
  tls_session (const tls_context& c, string_view host)
    : ssl_ (nullptr),
      input_ (nullptr),
      output_ (nullptr),
      ended_ (false),
      failed_ (false)
  {
    LIBOPENSSL_CXX_PRE (c.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (host.empty () || c.role () == tls_role::client);

    ssl_ = SSL_new (c.native_handle ());

    if (ssl_ == nullptr)
      throw_error ("unable to create TLS session");

    // From here on the destructor doesn't run if we throw, so free the
    // session ourselves.
    //
    ssl g (ssl_);

    bio i (BIO_new (BIO_s_mem ()));
    bio o (BIO_new (BIO_s_mem ()));

    if (i == nullptr || o == nullptr)
      throw_error ("unable to create TLS session buffers");

    // Until push_end() is called, an empty input buffer means that more
    // input is needed and not that the data ended.
    //
    BIO_set_mem_eof_return (i.get (), -1);

    // The session takes ownership of both buffers.
    //
    input_  = i.release ();
    output_ = o.release ();
    SSL_set_bio (ssl_, input_, output_);

    if (c.role () == tls_role::client)
    {
      SSL_set_connect_state (ssl_);

      if (!host.empty ())
      {
        const string h (host);

        // An IP address is matched against the certificate's IP addresses
        // and is not sent with SNI, which only takes names (RFC 6066, 3).
        //
        if (ASN1_OCTET_STRING* a = a2i_IPADDRESS (h.c_str ()))
        {
          ASN1_OCTET_STRING_free (a);

          if (X509_VERIFY_PARAM_set1_ip_asc (SSL_get0_param (ssl_),
                                             h.c_str ()) != 1)
            throw_error ("unable to set expected IP address {}", h);
        }
        else
        {
          ERR_clear_error (); // From a2i_IPADDRESS().

          if (SSL_set_tlsext_host_name (ssl_, h.c_str ()) != 1)
            throw_error ("unable to set server name {}", h);

          if (X509_VERIFY_PARAM_set1_host (SSL_get0_param (ssl_),
                                           h.c_str (),
                                           h.size ()) != 1)
            throw_error ("unable to set expected host name {}", h);
        }
      }
    }
    else
      SSL_set_accept_state (ssl_);

    g.release ();
  }

  void tls_session::
  push_input (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !ended_);

    for (size_t i (0); i != d.size (); )
    {
      const size_t n (min (d.size () - i, max_part));

      if (BIO_write (input_, d.data () + i, static_cast<int> (n)) !=
          static_cast<int> (n))
        throw_error ("unable to buffer TLS input");

      i += n;
    }
  }

  void tls_session::
  push_end () noexcept
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !ended_);

    ended_ = true;
    BIO_set_mem_eof_return (input_, 0);
  }

  size_t tls_session::
  output_size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr);

    return BIO_ctrl_pending (output_);
  }

  size_t tls_session::
  pull_output (span<char> out) noexcept
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr);

    const int n (BIO_read (output_,
                           out.data (),
                           static_cast<int> (min (out.size (), max_part))));

    return n > 0 ? static_cast<size_t> (n) : 0;
  }

  tls_result tls_session::
  handshake ()
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !failed_);
    LIBOPENSSL_CXX_PRE (!handshake_complete ());

    return result (SSL_do_handshake (ssl_), 0);
  }

  bool tls_session::
  handshake_complete () const noexcept
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr);

    return SSL_is_init_finished (ssl_) == 1;
  }

  tls_result tls_session::
  read (span<char> out)
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !failed_);
    LIBOPENSSL_CXX_PRE (handshake_complete () && !out.empty ());

    size_t n (0);
    const int r (SSL_read_ex (ssl_, out.data (), out.size (), &n));
    return result (r, n);
  }

  tls_result tls_session::
  write (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !failed_);
    LIBOPENSSL_CXX_PRE (handshake_complete () && !d.empty ());

    size_t n (0);
    const int r (SSL_write_ex (ssl_, d.data (), d.size (), &n));
    return result (r, n);
  }

  tls_result tls_session::
  shutdown ()
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr && !failed_);
    LIBOPENSSL_CXX_PRE (handshake_complete ());

    // The first call sends our notification and returns 0 unless the
    // peer's has already arrived. The call after that waits for the peer's.
    //
    int r (SSL_shutdown (ssl_));

    if (r == 0)
      r = SSL_shutdown (ssl_);

    return result (r, 0);
  }

  string_view tls_session::
  alpn_protocol () const noexcept
  {
    LIBOPENSSL_CXX_PRE (ssl_ != nullptr);

    const unsigned char* p;
    unsigned int n;
    SSL_get0_alpn_selected (ssl_, &p, &n);

    return p != nullptr
      ? string_view (reinterpret_cast<const char*> (p), n)
      : string_view ();
  }

  tls_result tls_session::
  result (int r, size_t n)
  {
    if (r == 1)
      return tls_result {tls_status::complete, n, error_code ()};

    switch (SSL_get_error (ssl_, r))
    {
      case SSL_ERROR_WANT_READ:
        return tls_result {tls_status::want_input, 0, error_code ()};

      case SSL_ERROR_ZERO_RETURN:
        return tls_result {tls_status::closed, 0, error_code ()};

      default:
        break;
    }

    // Anything else fails the connection. That includes the want for
    // output, which never happens since the output buffer grows as needed.
    //
    failed_ = true;
    throw_if_out_of_memory ();

    // OpenSSL reports a failed verification as such and keeps the reason
    // in the verification result.
    //
    const unsigned long e (ERR_peek_last_error ());
    const long v (SSL_get_verify_result (ssl_));

    if (ERR_GET_LIB (e) == ERR_LIB_SSL                        &&
        ERR_GET_REASON (e) == SSL_R_CERTIFICATE_VERIFY_FAILED &&
        v != X509_V_OK)
    {
      ERR_clear_error ();

      const error_code c (static_cast<int> (v), verify_category ());
      return tls_result {tls_status::failed, 0, c};
    }

    return tls_result {tls_status::failed, 0, last_error ()};
  }

  tls_session::
  tls_session (tls_session&& s) noexcept
    : ssl_ (exchange (s.ssl_, nullptr)),
      input_ (exchange (s.input_, nullptr)),
      output_ (exchange (s.output_, nullptr)),
      ended_ (s.ended_),
      failed_ (s.failed_)
  {
  }

  tls_session& tls_session::
  operator= (tls_session&& s) noexcept
  {
    if (this != &s)
    {
      SSL_free (ssl_);
      ssl_    = exchange (s.ssl_, nullptr);
      input_  = exchange (s.input_, nullptr);
      output_ = exchange (s.output_, nullptr);
      ended_  = s.ended_;
      failed_ = s.failed_;
    }

    return *this;
  }

  tls_session::
  ~tls_session ()
  {
    SSL_free (ssl_); // Frees the buffers as well.
  }
}
