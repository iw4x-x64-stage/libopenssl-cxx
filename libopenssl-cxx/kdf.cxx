// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/kdf.hxx>

#include <bit> // has_single_bit()

#include <openssl/kdf.h>
#include <openssl/core_names.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    // Fetch the KDF by name with the property query, derive n bytes with
    // the parameters, and return them.
    //
    string
    derive (const char* name,
            const string& properties,
            const OSSL_PARAM* ps,
            size_t n)
    {
      kdf k (EVP_KDF_fetch (
               nullptr,
               name,
               properties.empty () ? nullptr : properties.c_str ()));

      if (k == nullptr)
        throw_error ("unable to fetch KDF {}", name);

      kdf_ctx c (EVP_KDF_CTX_new (k.get ()));

      if (c == nullptr)
        throw_error ("unable to create KDF {} context", name);

      string r (n, '\0');

      if (EVP_KDF_derive (c.get (),
                          reinterpret_cast<unsigned char*> (r.data ()),
                          n,
                          ps) != 1)
        throw_error ("unable to derive key with {}", name);

      return r;
    }
  }

  string
  hkdf (const digest_algorithm& d,
        string_view key,
        string_view salt,
        string_view info,
        size_t n)
  {
    LIBOPENSSL_CXX_PRE (!d.xof ());
    LIBOPENSSL_CXX_PRE (n != 0 && n <= 255 * d.size ());

    // The KDF fetches the digest itself, by name and with the digest's
    // property query, which we leave out if there is none.
    //
    // Note that the parameters take non-const strings, even though OpenSSL
    // only reads them when setting.
    //
    string m (d.name ());
    string p (d.properties ());

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, m.data (), 0),
      octet_param (OSSL_KDF_PARAM_KEY, key),
      octet_param (OSSL_KDF_PARAM_SALT, salt),
      octet_param (OSSL_KDF_PARAM_INFO, info),
      OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_PROPERTIES,
                                        p.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    if (p.empty ())
      ps[4] = OSSL_PARAM_construct_end ();

    return derive ("HKDF", d.properties (), ps, n);
  }

  string
  pbkdf2 (const digest_algorithm& d,
          string_view password,
          string_view salt,
          uint64_t iterations,
          size_t n)
  {
    LIBOPENSSL_CXX_PRE (!d.xof ());
    LIBOPENSSL_CXX_PRE (iterations != 0 && n != 0);

    // Same as for HKDF above.
    //
    string m (d.name ());
    string p (d.properties ());

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_DIGEST, m.data (), 0),
      octet_param (OSSL_KDF_PARAM_PASSWORD, password),
      octet_param (OSSL_KDF_PARAM_SALT, salt),
      OSSL_PARAM_construct_uint64 (OSSL_KDF_PARAM_ITER, &iterations),
      OSSL_PARAM_construct_utf8_string (OSSL_KDF_PARAM_PROPERTIES,
                                        p.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    if (p.empty ())
      ps[4] = OSSL_PARAM_construct_end ();

    return derive ("PBKDF2", d.properties (), ps, n);
  }

  string
  scrypt (string_view password,
          string_view salt,
          uint64_t cost,
          uint32_t block_size,
          uint32_t parallelization,
          size_t n)
  {
    LIBOPENSSL_CXX_PRE (cost > 1 && has_single_bit (cost));
    LIBOPENSSL_CXX_PRE (block_size != 0 && parallelization != 0 && n != 0);

    OSSL_PARAM ps[] {
      octet_param (OSSL_KDF_PARAM_PASSWORD, password),
      octet_param (OSSL_KDF_PARAM_SALT, salt),
      OSSL_PARAM_construct_uint64 (OSSL_KDF_PARAM_SCRYPT_N, &cost),
      OSSL_PARAM_construct_uint32 (OSSL_KDF_PARAM_SCRYPT_R, &block_size),
      OSSL_PARAM_construct_uint32 (OSSL_KDF_PARAM_SCRYPT_P, &parallelization),
      OSSL_PARAM_construct_end ()};

    return derive ("SCRYPT", string (), ps, n);
  }
}
