// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/pkey.hxx>

#include <memory>       // unique_ptr
#include <climits>      // INT_MAX
#include <utility>      // exchange()
#include <system_error> // error_code

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    struct decoder_ctx_deleter
    {
      void
      operator() (OSSL_DECODER_CTX* c) const noexcept
      {
        OSSL_DECODER_CTX_free (c);
      }
    };

    using decoder_ctx = unique_ptr<OSSL_DECODER_CTX, decoder_ctx_deleter>;

    struct encoder_ctx_deleter
    {
      void
      operator() (OSSL_ENCODER_CTX* c) const noexcept
      {
        OSSL_ENCODER_CTX_free (c);
      }
    };

    using encoder_ctx = unique_ptr<OSSL_ENCODER_CTX, encoder_ctx_deleter>;

    struct param_bld_deleter
    {
      void
      operator() (OSSL_PARAM_BLD* b) const noexcept {OSSL_PARAM_BLD_free (b);}
    };

    using param_bld = unique_ptr<OSSL_PARAM_BLD, param_bld_deleter>;

    struct params_deleter
    {
      void
      operator() (OSSL_PARAM* p) const noexcept {OSSL_PARAM_free (p);}
    };

    using params = unique_ptr<OSSL_PARAM, params_deleter>;

    // Generate a key pair of the type with the parameters, if any, and
    // return it.
    //
    EVP_PKEY*
    generate_key (const char* type, const OSSL_PARAM* ps)
    {
      pkey_ctx c (EVP_PKEY_CTX_new_from_name (nullptr, type, nullptr));

      if (c == nullptr)
        throw_error ("unable to fetch key type {}", type);

      if (EVP_PKEY_keygen_init (c.get ()) != 1)
        throw_error ("unable to initialize {} key generation", type);

      if (ps != nullptr && EVP_PKEY_CTX_set_params (c.get (), ps) != 1)
        throw_error ("unable to set {} key generation parameters", type);

      EVP_PKEY* r (nullptr);

      if (EVP_PKEY_generate (c.get (), &r) != 1)
        throw_error ("unable to generate {} key", type);

      return r;
    }
  }

  pkey pkey::
  generate (const char* type)
  {
    LIBOPENSSL_CXX_PRE (type != nullptr);

    return pkey (generate_key (type, nullptr), true);
  }

  pkey pkey::
  generate_ec (const char* curve)
  {
    LIBOPENSSL_CXX_PRE (curve != nullptr);

    // Note that the parameter takes a non-const string, even though OpenSSL
    // only reads it when setting.
    //
    string c (curve);

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_utf8_string (OSSL_PKEY_PARAM_GROUP_NAME,
                                        c.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    return pkey (generate_key ("EC", ps), true);
  }

  pkey pkey::
  generate_rsa (size_t bits)
  {
    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_size_t (OSSL_PKEY_PARAM_RSA_BITS, &bits),
      OSSL_PARAM_construct_end ()};

    return pkey (generate_key ("RSA", ps), true);
  }

  pkey pkey::
  load (string_view data, const string_view* passphrase, int selection)
  {
    const bool priv (selection == EVP_PKEY_KEYPAIR);
    const char* what (priv ? "private" : "public");

    // Let the decoder detect PEM and DER, as well as the structure of a
    // private key, but only accept the X.509 structure for a public key.
    // The decoder also only accepts what the selection asks for, so a
    // public key is never taken for a key pair.
    //
    EVP_PKEY* k (nullptr);

    decoder_ctx c (
      OSSL_DECODER_CTX_new_for_pkey (&k,
                                     nullptr /* input type */,
                                     priv ? nullptr : "SubjectPublicKeyInfo",
                                     nullptr /* key type */,
                                     selection,
                                     nullptr,
                                     nullptr));

    if (c == nullptr)
      throw_error ("unable to create {} key decoder", what);

    if (passphrase != nullptr &&
        OSSL_DECODER_CTX_set_passphrase (c.get (),
                                         bytes (*passphrase),
                                         passphrase->size ()) != 1)
      throw_error ("unable to set private key passphrase");

    // The decoder advances the pointer past what it decoded and reduces the
    // size by as much.
    //
    const unsigned char* p (bytes (data));
    size_t n (data.size ());

    if (OSSL_DECODER_from_data (c.get (), &p, &n) != 1)
    {
      const error_code e (last_error ());
      throw invalid_data ("invalid {} key: {}", what, e.message ());
    }

    pkey r (k, priv);

    const string_view rest (reinterpret_cast<const char*> (p), n);

    if (rest.find_first_not_of (" \t\r\n") != string_view::npos)
      throw invalid_data ("invalid {} key: trailing data", what);

    return r;
  }

  pkey pkey::
  load_private (string_view data)
  {
    return load (data, nullptr, EVP_PKEY_KEYPAIR);
  }

  pkey pkey::
  load_private (string_view data, string_view passphrase)
  {
    return load (data, &passphrase, EVP_PKEY_KEYPAIR);
  }

  pkey pkey::
  load_public (string_view data)
  {
    return load (data, nullptr, EVP_PKEY_PUBLIC_KEY);
  }

  pkey pkey::
  from_raw_public (const char* type, string_view d, const char* curve)
  {
    LIBOPENSSL_CXX_PRE (type != nullptr);

    pkey_ctx c (EVP_PKEY_CTX_new_from_name (nullptr, type, nullptr));

    if (c == nullptr)
      throw_error ("unable to fetch key type {}", type);

    if (EVP_PKEY_fromdata_init (c.get ()) != 1)
      throw_error ("unable to initialize {} key import", type);

    string g (curve != nullptr ? curve : "");

    OSSL_PARAM ps[] {
      octet_param (OSSL_PKEY_PARAM_PUB_KEY, d),
      OSSL_PARAM_construct_utf8_string (OSSL_PKEY_PARAM_GROUP_NAME,
                                        g.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    if (curve == nullptr)
      ps[1] = OSSL_PARAM_construct_end ();

    EVP_PKEY* k (nullptr);

    if (EVP_PKEY_fromdata (c.get (), &k, EVP_PKEY_PUBLIC_KEY, ps) != 1)
    {
      const error_code e (last_error ());
      throw invalid_data ("invalid {} public key: {}", type, e.message ());
    }

    pkey r (k, false);

    // Importing the key checks its encoding and, for EC, that the point is
    // on the curve. The public key check also rejects the point at infinity
    // and a point of the wrong order, which can only be on a curve with a
    // cofactor. A type that has no such check says so with -2, possibly
    // recording an error that we clear.
    //
    pkey_ctx v (EVP_PKEY_CTX_new_from_pkey (nullptr, k, nullptr));

    if (v == nullptr)
      throw_error ("unable to create {} key context", type);

    if (const int x (EVP_PKEY_public_check (v.get ())); x != 1 && x != -2)
    {
      const error_code e (last_error ());
      throw invalid_data ("invalid {} public key: {}", type, e.message ());
    }

    ERR_clear_error ();
    return r;
  }

  pkey pkey::
  from_rsa_public (string_view n, string_view e)
  {
    LIBOPENSSL_CXX_PRE (n.size () <= INT_MAX && e.size () <= INT_MAX);

    bignum bn (BN_bin2bn (bytes (n), static_cast<int> (n.size ()), nullptr));
    bignum be (BN_bin2bn (bytes (e), static_cast<int> (e.size ()), nullptr));

    if (bn == nullptr || be == nullptr)
      throw_error ("unable to convert RSA public key numbers");

    param_bld b (OSSL_PARAM_BLD_new ());

    auto push ([&b] (const char* name, const bignum& v)
    {
      return OSSL_PARAM_BLD_push_BN (b.get (), name, v.get ()) == 1;
    });

    if (b == nullptr                      ||
        !push (OSSL_PKEY_PARAM_RSA_N, bn) ||
        !push (OSSL_PKEY_PARAM_RSA_E, be))
      throw_error ("unable to build RSA public key parameters");

    params ps (OSSL_PARAM_BLD_to_param (b.get ()));

    if (ps == nullptr)
      throw_error ("unable to build RSA public key parameters");

    pkey_ctx c (EVP_PKEY_CTX_new_from_name (nullptr, "RSA", nullptr));

    if (c == nullptr)
      throw_error ("unable to fetch key type RSA");

    if (EVP_PKEY_fromdata_init (c.get ()) != 1)
      throw_error ("unable to initialize RSA key import");

    EVP_PKEY* k (nullptr);

    if (EVP_PKEY_fromdata (c.get (), &k, EVP_PKEY_PUBLIC_KEY, ps.get ()) != 1)
      throw_error ("unable to import RSA public key");

    pkey r (k, false);

    // Importing takes any numbers, an even modulus included, so run them
    // through the public key check as from_raw_public() does.
    //
    pkey_ctx v (EVP_PKEY_CTX_new_from_pkey (nullptr, k, nullptr));

    if (v == nullptr)
      throw_error ("unable to create RSA key context");

    if (EVP_PKEY_public_check (v.get ()) != 1)
    {
      const error_code e (last_error ());
      throw invalid_data ("invalid RSA public key: {}", e.message ());
    }

    return r;
  }

  pkey pkey::
  from_raw_private (const char* type, string_view d)
  {
    LIBOPENSSL_CXX_PRE (type != nullptr);

    EVP_PKEY* k (EVP_PKEY_new_raw_private_key_ex (nullptr,
                                                  type,
                                                  nullptr,
                                                  bytes (d),
                                                  d.size ()));
    if (k == nullptr)
    {
      const error_code e (last_error ());
      throw invalid_data ("invalid {} private key: {}", type, e.message ());
    }

    return pkey (k, true);
  }

  string pkey::
  save (key_format f, const string_view* passphrase, int selection) const
  {
    const char* s (selection != EVP_PKEY_KEYPAIR ? "SubjectPublicKeyInfo"    :
                   passphrase == nullptr         ? "PrivateKeyInfo"          :
                                                   "EncryptedPrivateKeyInfo");

    encoder_ctx c (
      OSSL_ENCODER_CTX_new_for_pkey (pkey_,
                                     selection,
                                     f == key_format::pem ? "PEM" : "DER",
                                     s,
                                     nullptr));

    // The context is created even if no encoder supports the key, so check
    // that there is one.
    //
    if (c == nullptr || OSSL_ENCODER_CTX_get_num_encoders (c.get ()) == 0)
      throw_error ("unable to create {} key encoder", type_name ());

    if (passphrase != nullptr)
    {
      if (OSSL_ENCODER_CTX_set_cipher (c.get (), "AES-256-CBC", nullptr) != 1)
        throw_error ("unable to set private key cipher");

      if (OSSL_ENCODER_CTX_set_passphrase (c.get (),
                                           bytes (*passphrase),
                                           passphrase->size ()) != 1)
        throw_error ("unable to set private key passphrase");
    }

    // The encoder allocates the buffer, which we wipe on the way out since
    // it may hold the private key.
    //
    struct buffer
    {
      unsigned char* data = nullptr;
      size_t         size = 0;

      ~buffer () {OPENSSL_clear_free (data, size);}
    } b;

    if (OSSL_ENCODER_to_data (c.get (), &b.data, &b.size) != 1)
      throw_error ("unable to encode {} key", type_name ());

    return string (reinterpret_cast<const char*> (b.data), b.size);
  }

  string pkey::
  save_private (key_format f) const
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr && private_);

    return save (f, nullptr, EVP_PKEY_KEYPAIR);
  }

  string pkey::
  save_private (key_format f, string_view passphrase) const
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr && private_);

    return save (f, &passphrase, EVP_PKEY_KEYPAIR);
  }

  string pkey::
  save_public (key_format f) const
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr);

    return save (f, nullptr, EVP_PKEY_PUBLIC_KEY);
  }

  string pkey::
  raw_public () const
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr);

    // The types whose public key is a byte string (X25519, Ed25519) return
    // it as the raw public key. EC has no raw public key, only the encoded
    // point (SEC 1, 2.3.3).
    //
    size_t n;

    if (EVP_PKEY_get_raw_public_key (pkey_, nullptr, &n) == 1)
    {
      string r (n, '\0');

      if (EVP_PKEY_get_raw_public_key (
            pkey_,
            reinterpret_cast<unsigned char*> (r.data ()),
            &n) != 1)
        throw_error ("unable to get {} raw public key", type_name ());

      r.resize (n);
      return r;
    }

    ERR_clear_error ();

    // Query the size first.
    //
    if (EVP_PKEY_get_octet_string_param (pkey_,
                                         OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         nullptr,
                                         0,
                                         &n) != 1)
      throw_error ("unable to get {} raw public key", type_name ());

    string r (n, '\0');

    if (EVP_PKEY_get_octet_string_param (
          pkey_,
          OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
          reinterpret_cast<unsigned char*> (r.data ()),
          r.size (),
          &n) != 1)
      throw_error ("unable to get {} raw public key", type_name ());

    r.resize (n);
    return r;
  }

  string pkey::
  raw_private () const
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr && private_);

    size_t n;

    if (EVP_PKEY_get_raw_private_key (pkey_, nullptr, &n) != 1)
      throw_error ("unable to get {} raw private key", type_name ());

    string r (n, '\0');

    if (EVP_PKEY_get_raw_private_key (
          pkey_,
          reinterpret_cast<unsigned char*> (r.data ()),
          &n) != 1)
      throw_error ("unable to get {} raw private key", type_name ());

    r.resize (n);
    return r;
  }

  const char* pkey::
  type_name () const noexcept
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr);

    return EVP_PKEY_get0_type_name (pkey_);
  }

  bool pkey::
  is_a (const char* type) const noexcept
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr && type != nullptr);

    return EVP_PKEY_is_a (pkey_, type) == 1;
  }

  size_t pkey::
  bits () const noexcept
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr);

    return static_cast<size_t> (EVP_PKEY_get_bits (pkey_));
  }

  size_t pkey::
  security_bits () const noexcept
  {
    LIBOPENSSL_CXX_PRE (pkey_ != nullptr);

    return static_cast<size_t> (EVP_PKEY_get_security_bits (pkey_));
  }

  pkey::
  pkey (const pkey& k)
    : pkey_ (k.pkey_), private_ (k.private_)
  {
    if (pkey_ != nullptr)
      EVP_PKEY_up_ref (pkey_);
  }

  pkey::
  pkey (pkey&& k) noexcept
    : pkey_ (exchange (k.pkey_, nullptr)), private_ (k.private_)
  {
  }

  pkey& pkey::
  operator= (const pkey& k)
  {
    if (this != &k)
    {
      if (k.pkey_ != nullptr)
        EVP_PKEY_up_ref (k.pkey_);

      EVP_PKEY_free (pkey_);
      pkey_    = k.pkey_;
      private_ = k.private_;
    }

    return *this;
  }

  pkey& pkey::
  operator= (pkey&& k) noexcept
  {
    if (this != &k)
    {
      EVP_PKEY_free (pkey_);
      pkey_    = exchange (k.pkey_, nullptr);
      private_ = k.private_;
    }

    return *this;
  }

  pkey::
  ~pkey ()
  {
    EVP_PKEY_free (pkey_);
  }
}
