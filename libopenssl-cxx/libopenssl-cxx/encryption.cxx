// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/encryption.hxx>

#include <system_error> // error_code

#include <openssl/evp.h>
#include <openssl/core_names.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    size_t
    key_size (const pkey& k) noexcept
    {
      return (k.bits () + 7) / 8;
    }

    size_t
    max_size (const pkey& k,
              const digest_algorithm* d,
              rsa_encryption_padding p)
    {
      // The padding takes 11 bytes for PKCS#1 v1.5 and twice the digest size
      // plus 2 for OAEP (see 7.1.1 and 7.2.1 in RFC 8017).
      //
      const size_t n (key_size (k));
      const size_t o (p == rsa_encryption_padding::pkcs1
                      ? 11
                      : 2 * (d != nullptr ? d->size () : 20) + 2);

      return n > o ? n - o : 0;
    }

    pkey_ctx
    start (const pkey& k,
           const digest_algorithm* d,
           rsa_encryption_padding p,
           bool encrypt)
    {
      const char* what (encrypt ? "encryption" : "decryption");

      pkey_ctx c (EVP_PKEY_CTX_new_from_pkey (nullptr,
                                              k.native_handle (),
                                              nullptr));
      if (c == nullptr)
        throw_error ("unable to create RSA {} context", what);

      if ((encrypt
           ? EVP_PKEY_encrypt_init_ex (c.get (), nullptr)
           : EVP_PKEY_decrypt_init_ex (c.get (), nullptr)) != 1)
        throw_error ("unable to initialize RSA {}", what);

      // Set OAEP's digests even if they are SHA-1, which OpenSSL defaults to,
      // so that the parameters are the ones in the header whatever the
      // provider's default.
      //
      // Note that the parameters take non-const strings, even though OpenSSL
      // only reads them when setting.
      //
      char oaep[]  = OSSL_PKEY_RSA_PAD_MODE_OAEP;
      char pkcs1[] = OSSL_PKEY_RSA_PAD_MODE_PKCSV15;
      char sha1[]  = "SHA1";

      char* n (d != nullptr ? const_cast<char*> (d->name ()) : sha1);
      char* q (d != nullptr && !d->properties ().empty ()
               ? const_cast<char*> (d->properties ().c_str ())
               : nullptr);

      OSSL_PARAM ps[6];
      OSSL_PARAM* i (ps);

      *i++ = OSSL_PARAM_construct_utf8_string (
        OSSL_ASYM_CIPHER_PARAM_PAD_MODE,
        p == rsa_encryption_padding::oaep ? oaep : pkcs1,
        0);

      if (p == rsa_encryption_padding::oaep)
      {
        *i++ = OSSL_PARAM_construct_utf8_string (
          OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, n, 0);

        *i++ = OSSL_PARAM_construct_utf8_string (
          OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, n, 0);

        if (q != nullptr)
        {
          *i++ = OSSL_PARAM_construct_utf8_string (
            OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS, q, 0);

          *i++ = OSSL_PARAM_construct_utf8_string (
            OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS, q, 0);
        }
      }

      *i = OSSL_PARAM_construct_end ();

      if (EVP_PKEY_CTX_set_params (c.get (), ps) != 1)
        throw_error ("unable to set RSA {} padding", what);

      return c;
    }

    string
    encrypt_data (const pkey& k,
                  const digest_algorithm* d,
                  string_view data,
                  rsa_encryption_padding p)
    {
      if (const size_t m (max_size (k, d, p)); data.size () > m)
        throw invalid_argument (
          "data of {} bytes is too large for {}-bit RSA key with this "
          "padding, which takes at most {} bytes",
          data.size (), k.bits (), m);

      pkey_ctx c (start (k, d, p, true));

      // The first call returns the result size.
      //
      size_t n;

      if (EVP_PKEY_encrypt (c.get (),
                            nullptr,
                            &n,
                            bytes (data),
                            data.size ()) != 1)
        throw_error ("unable to encrypt with RSA key");

      string r (n, '\0');

      if (EVP_PKEY_encrypt (c.get (),
                            reinterpret_cast<unsigned char*> (r.data ()),
                            &n,
                            bytes (data),
                            data.size ()) != 1)
        throw_error ("unable to encrypt with RSA key");

      r.resize (n);
      return r;
    }

    string
    decrypt_data (const pkey& k,
                  const digest_algorithm* d,
                  string_view data,
                  rsa_encryption_padding p)
    {
      if (data.size () != key_size (k))
        throw invalid_data ("invalid RSA ciphertext size {} for {}-bit key",
                            data.size (), k.bits ());

      pkey_ctx c (start (k, d, p, false));

      // The first call returns the largest result size and the second one
      // checks the padding, so its failure normally means invalid data.
      //
      size_t n;

      if (EVP_PKEY_decrypt (c.get (),
                            nullptr,
                            &n,
                            bytes (data),
                            data.size ()) != 1)
        throw_error ("unable to decrypt with RSA key");

      string r (n, '\0');

      if (EVP_PKEY_decrypt (c.get (),
                            reinterpret_cast<unsigned char*> (r.data ()),
                            &n,
                            bytes (data),
                            data.size ()) != 1)
      {
        throw_if_out_of_memory ();

        const error_code e (last_error ());
        throw invalid_data ("invalid RSA ciphertext: {}", e.message ());
      }

      r.resize (n);
      return r;
    }
  }

  size_t
  max_encrypted_size (const pkey& k, rsa_encryption_padding p)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));

    return max_size (k, nullptr, p);
  }

  size_t
  max_encrypted_size (const pkey& k, const digest_algorithm& d)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);

    return max_size (k, &d, rsa_encryption_padding::oaep);
  }

  string
  encrypt (const pkey& k, string_view data, rsa_encryption_padding p)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));

    return encrypt_data (k, nullptr, data, p);
  }

  string
  encrypt (const pkey& k, const digest_algorithm& d, string_view data)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);

    return encrypt_data (k, &d, data, rsa_encryption_padding::oaep);
  }

  string
  decrypt (const pkey& k, string_view data, rsa_encryption_padding p)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));
    LIBOPENSSL_CXX_PRE (k.has_private ());

    return decrypt_data (k, nullptr, data, p);
  }

  string
  decrypt (const pkey& k, const digest_algorithm& d, string_view data)
  {
    LIBOPENSSL_CXX_PRE (k.native_handle () != nullptr && k.is_a ("RSA"));
    LIBOPENSSL_CXX_PRE (k.has_private ());
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);

    return decrypt_data (k, &d, data, rsa_encryption_padding::oaep);
  }
}
