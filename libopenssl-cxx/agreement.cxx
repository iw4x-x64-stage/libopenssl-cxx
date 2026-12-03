// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/agreement.hxx>

#include <cstring>      // strcmp()
#include <system_error> // error_code

#include <openssl/evp.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  string
  shared_secret (const pkey& ours, const pkey& peer)
  {
    LIBOPENSSL_CXX_PRE (ours.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (peer.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (ours.has_private ());
    LIBOPENSSL_CXX_PRE (strcmp (ours.type_name (), peer.type_name ()) == 0);

    const char* t (ours.type_name ());

    pkey_ctx c (EVP_PKEY_CTX_new_from_pkey (nullptr,
                                            ours.native_handle (),
                                            nullptr));
    if (c == nullptr)
      throw_error ("unable to create {} key context", t);

    if (EVP_PKEY_derive_init (c.get ()) != 1)
      throw_error ("unable to initialize {} key agreement", t);

    // Let OpenSSL validate the peer's key, which includes checking that an
    // EC key is on the curve.
    //
    // Note that the X25519 keys that make the secret zero only fail the
    // derivation itself, so we report its failure as invalid data as well.
    //
    auto invalid ([t] ()
    {
      const error_code e (last_error ());
      return invalid_data ("invalid {} peer key: {}", t, e.message ());
    });

    if (EVP_PKEY_derive_set_peer_ex (c.get (), peer.native_handle (), 1) != 1)
      throw invalid ();

    // The first call returns the secret size.
    //
    size_t n;

    if (EVP_PKEY_derive (c.get (), nullptr, &n) != 1)
      throw_error ("unable to get {} shared secret size", t);

    string r (n, '\0');

    if (EVP_PKEY_derive (c.get (),
                         reinterpret_cast<unsigned char*> (r.data ()),
                         &n) != 1)
      throw invalid ();

    r.resize (n);
    return r;
  }
}
