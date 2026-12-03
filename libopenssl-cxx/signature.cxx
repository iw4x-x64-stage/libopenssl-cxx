// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/signature.hxx>

#include <memory>  // unique_ptr
#include <utility> // exchange()

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    struct bignum_deleter
    {
      void
      operator() (BIGNUM* n) const noexcept {BN_free (n);}
    };

    using bignum = unique_ptr<BIGNUM, bignum_deleter>;

    struct ecdsa_sig_deleter
    {
      void
      operator() (ECDSA_SIG* s) const noexcept {ECDSA_SIG_free (s);}
    };

    using ecdsa_sig = unique_ptr<ECDSA_SIG, ecdsa_sig_deleter>;

    // Return a context for signing with the key, if sign is true, and for
    // verifying otherwise. The digest may be absent and the padding only
    // applies to an RSA key.
    //
    md_ctx
    start (const pkey& k, const digest_algorithm* d, rsa_padding p, bool sign)
    {
      md_ctx c (EVP_MD_CTX_new ());

      if (c == nullptr)
        throw_error ("unable to create signature context");

      // Pass the digest by name, which the key's provider fetches itself
      // with the digest's property query.
      //
      const char* n (d != nullptr ? d->name () : nullptr);
      const char* q (d != nullptr && !d->properties ().empty ()
                     ? d->properties ().c_str ()
                     : nullptr);

      const char* what (sign ? "signing" : "verification");

      EVP_PKEY_CTX* pc (nullptr); // Owned by the context.

      if ((sign
           ? EVP_DigestSignInit_ex (c.get (),
                                    &pc,
                                    n,
                                    nullptr,
                                    q,
                                    k.native_handle (),
                                    nullptr)
           : EVP_DigestVerifyInit_ex (c.get (),
                                      &pc,
                                      n,
                                      nullptr,
                                      q,
                                      k.native_handle (),
                                      nullptr)) != 1)
        throw_error ("unable to initialize {} {}", k.type_name (), what);

      if (p == rsa_padding::pss)
      {
        // Note that the parameters take non-const strings, even though
        // OpenSSL only reads them when setting.
        //
        char mode[] = OSSL_PKEY_RSA_PAD_MODE_PSS;
        char salt[] = OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST;

        OSSL_PARAM ps[] {
          OSSL_PARAM_construct_utf8_string (OSSL_SIGNATURE_PARAM_PAD_MODE,
                                            mode,
                                            0),
          OSSL_PARAM_construct_utf8_string (OSSL_SIGNATURE_PARAM_PSS_SALTLEN,
                                            salt,
                                            0),
          OSSL_PARAM_construct_end ()};

        if (EVP_PKEY_CTX_set_params (pc, ps) != 1)
          throw_error ("unable to set {} PSS padding", k.type_name ());
      }

      return c;
    }

    string
    sign_data (const pkey& k,
               const digest_algorithm* d,
               string_view data,
               rsa_padding p)
    {
      md_ctx c (start (k, d, p, true));

      // The first call returns the maximum signature size and the second one
      // the actual size, which may be smaller (for example, ECDSA's DER).
      //
      size_t n;

      if (EVP_DigestSign (c.get (), nullptr, &n, bytes (data), data.size ())
          != 1)
        throw_error ("unable to sign with {} key", k.type_name ());

      string r (n, '\0');

      if (EVP_DigestSign (c.get (),
                          reinterpret_cast<unsigned char*> (r.data ()),
                          &n,
                          bytes (data),
                          data.size ()) != 1)
        throw_error ("unable to sign with {} key", k.type_name ());

      r.resize (n);
      return r;
    }

    bool
    verify_data (const pkey& k,
                 const digest_algorithm* d,
                 string_view data,
                 string_view sig,
                 rsa_padding p)
    {
      md_ctx c (start (k, d, p, false));

      // See the header for why anything but a match is false.
      //
      const int r (EVP_DigestVerify (c.get (),
                                     bytes (sig),
                                     sig.size (),
                                     bytes (data),
                                     data.size ()));
      ERR_clear_error ();
      return r == 1;
    }
  }

  string
  sign (const pkey& k, string_view data)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.has_private ());

    return sign_data (k, nullptr, data, rsa_padding::pkcs1);
  }

  string
  sign (const pkey& k,
        const digest_algorithm& d,
        string_view data,
        rsa_padding p)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.has_private ());
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (p == rsa_padding::pkcs1 || k.is_a ("RSA"));

    return sign_data (k, &d, data, p);
  }

  bool
  verify (const pkey& k, string_view data, string_view sig)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr);

    return verify_data (k, nullptr, data, sig, rsa_padding::pkcs1);
  }

  bool
  verify (const pkey& k,
          const digest_algorithm& d,
          string_view data,
          string_view sig,
          rsa_padding p)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (p == rsa_padding::pkcs1 || k.is_a ("RSA"));

    return verify_data (k, &d, data, sig, p);
  }

  // signer
  //

  signer::
  signer (const pkey& k, const digest_algorithm& d, rsa_padding p)
    : ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.has_private ());
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (p == rsa_padding::pkcs1 || k.is_a ("RSA"));

    ctx_ = start (k, &d, p, true).release ();
  }

  void signer::
  append (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    if (EVP_DigestSignUpdate (ctx_, d.data (), d.size ()) != 1)
      throw_error ("unable to update signature");
  }

  string signer::
  finish ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    finished_ = true;

    // Same as in sign_data() above.
    //
    size_t n;

    if (EVP_DigestSignFinal (ctx_, nullptr, &n) != 1)
      throw_error ("unable to finish signature");

    string r (n, '\0');

    if (EVP_DigestSignFinal (ctx_,
                             reinterpret_cast<unsigned char*> (r.data ()),
                             &n) != 1)
      throw_error ("unable to finish signature");

    r.resize (n);
    return r;
  }

  signer::
  signer (signer&& s) noexcept
    : ctx_ (exchange (s.ctx_, nullptr)), finished_ (s.finished_)
  {
  }

  signer& signer::
  operator= (signer&& s) noexcept
  {
    if (this != &s)
    {
      EVP_MD_CTX_free (ctx_);
      ctx_      = exchange (s.ctx_, nullptr);
      finished_ = s.finished_;
    }

    return *this;
  }

  signer::
  ~signer ()
  {
    EVP_MD_CTX_free (ctx_);
  }

  // verifier
  //

  verifier::
  verifier (const pkey& k, const digest_algorithm& d, rsa_padding p)
    : ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (p == rsa_padding::pkcs1 || k.is_a ("RSA"));

    ctx_ = start (k, &d, p, false).release ();
  }

  void verifier::
  append (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    if (EVP_DigestVerifyUpdate (ctx_, d.data (), d.size ()) != 1)
      throw_error ("unable to update signature verification");
  }

  bool verifier::
  finish (string_view sig)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    finished_ = true;

    // See the header for why anything but a match is false.
    //
    const int r (EVP_DigestVerifyFinal (ctx_, bytes (sig), sig.size ()));
    ERR_clear_error ();
    return r == 1;
  }

  verifier::
  verifier (verifier&& v) noexcept
    : ctx_ (exchange (v.ctx_, nullptr)), finished_ (v.finished_)
  {
  }

  verifier& verifier::
  operator= (verifier&& v) noexcept
  {
    if (this != &v)
    {
      EVP_MD_CTX_free (ctx_);
      ctx_      = exchange (v.ctx_, nullptr);
      finished_ = v.finished_;
    }

    return *this;
  }

  verifier::
  ~verifier ()
  {
    EVP_MD_CTX_free (ctx_);
  }

  // ECDSA signature formats
  //

  string
  ecdsa_raw_signature (string_view der, size_t n)
  {
    LIBOPENSSL_CXX_PRE (n != 0);

    // Decode the whole signature, which must be nothing but the sequence.
    //
    const unsigned char* p (bytes (der));

    ecdsa_sig s (d2i_ECDSA_SIG (nullptr, &p, static_cast<long> (der.size ())));

    if (s == nullptr || p != bytes (der) + der.size ())
    {
      ERR_clear_error ();
      throw invalid_data ("invalid DER ECDSA signature");
    }

    const BIGNUM* r;
    const BIGNUM* t;
    ECDSA_SIG_get0 (s.get (), &r, &t);

    if (static_cast<size_t> (BN_num_bytes (r)) > n ||
        static_cast<size_t> (BN_num_bytes (t)) > n)
      throw invalid_data ("ECDSA signature integer longer than {} bytes", n);

    // Write each number with leading zeros up to its size.
    //
    string x (2 * n, '\0');
    unsigned char* b (reinterpret_cast<unsigned char*> (x.data ()));

    if (BN_bn2binpad (r, b, static_cast<int> (n)) < 0 ||
        BN_bn2binpad (t, b + n, static_cast<int> (n)) < 0)
      throw_error ("unable to convert ECDSA signature");

    return x;
  }

  string
  ecdsa_der_signature (string_view raw)
  {
    if (raw.empty () || raw.size () % 2 != 0)
      throw invalid_data ("raw ECDSA signature of {} bytes", raw.size ());

    const int n (static_cast<int> (raw.size () / 2));

    bignum r (BN_bin2bn (bytes (raw), n, nullptr));
    bignum t (BN_bin2bn (bytes (raw) + n, n, nullptr));

    if (r == nullptr || t == nullptr)
      throw_error ("unable to convert ECDSA signature");

    ecdsa_sig s (ECDSA_SIG_new ());

    if (s == nullptr)
      throw_error ("unable to create ECDSA signature");

    // The signature takes the numbers over only if it succeeds.
    //
    if (ECDSA_SIG_set0 (s.get (), r.get (), t.get ()) != 1)
      throw_error ("unable to convert ECDSA signature");

    r.release ();
    t.release ();

    // Query the size first.
    //
    const int m (i2d_ECDSA_SIG (s.get (), nullptr));

    if (m <= 0)
      throw_error ("unable to encode ECDSA signature");

    string x (static_cast<size_t> (m), '\0');
    unsigned char* b (reinterpret_cast<unsigned char*> (x.data ()));

    if (i2d_ECDSA_SIG (s.get (), &b) != m)
      throw_error ("unable to encode ECDSA signature");

    return x;
  }
}
