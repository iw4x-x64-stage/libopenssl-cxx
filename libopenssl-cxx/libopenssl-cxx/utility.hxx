// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <new>          // bad_alloc
#include <memory>       // unique_ptr
#include <format>
#include <utility>      // forward()
#include <string_view>
#include <system_error> // error_code

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <libopenssl-cxx/types.hxx>

// Implementation details shared by the source files. This header is not
// installed (see the buildfile for details).
//
namespace openssl
{
  // If the OpenSSL function that just failed ran out of memory, then clear
  // the thread's error queue and throw std::bad_alloc.
  //
  inline void
  throw_if_out_of_memory ()
  {
    // Since 3.2 the allocation functions record their failure themselves,
    // which makes it the earliest error, and some of the functions up the
    // stack add more errors after it. So look at both ends of the queue.
    //
    auto malloc_failure ([] (unsigned long e)
    {
      return !ERR_SYSTEM_ERROR (e) &&
             ERR_GET_REASON (e) == ERR_R_MALLOC_FAILURE;
    });

    if (malloc_failure (ERR_peek_error ()) ||
        malloc_failure (ERR_peek_last_error ()))
    {
      ERR_clear_error ();
      throw std::bad_alloc ();
    }
  }

  // Throw error for the OpenSSL function that just failed, with the message
  // formatted from the arguments, and clear the thread's error queue (see
  // last_error() for details). If OpenSSL ran out of memory, then throw
  // std::bad_alloc instead.
  //
  template <std::formattable<char>... A> [[noreturn]] void
  throw_error (std::format_string<A...> f, A&&... a)
  {
    throw_if_out_of_memory ();
    throw error (last_error (), f, std::forward<A> (a)...);
  }

  // Return the data as the pointer that the OpenSSL functions take.
  //
  // Note that an empty view may have no data at all, while some functions
  // take a null pointer to mean something else, for example, that the key
  // stays the same. So we never pass a null pointer for empty data.
  //
  inline const unsigned char*
  bytes (std::string_view s) noexcept
  {
    return reinterpret_cast<const unsigned char*> (
      s.data () != nullptr ? s.data () : "");
  }

  // Return the OSSL_PARAM of an octet string with the data.
  //
  // Note that the parameter takes a non-const buffer, even though OpenSSL
  // only reads it when setting.
  //
  inline OSSL_PARAM
  octet_param (const char* n, std::string_view s) noexcept
  {
    return OSSL_PARAM_construct_octet_string (
      n,
      const_cast<unsigned char*> (bytes (s)),
      s.size ());
  }

  // Owning handles of the OpenSSL objects that a function frees on return
  // unless it releases them into one of our objects.
  //
  struct md_ctx_deleter
  {
    void
    operator() (EVP_MD_CTX* c) const noexcept {EVP_MD_CTX_free (c);}
  };

  using md_ctx = std::unique_ptr<EVP_MD_CTX, md_ctx_deleter>;

  struct cipher_ctx_deleter
  {
    void
    operator() (EVP_CIPHER_CTX* c) const noexcept {EVP_CIPHER_CTX_free (c);}
  };

  using cipher_ctx = std::unique_ptr<EVP_CIPHER_CTX, cipher_ctx_deleter>;

  struct mac_ctx_deleter
  {
    void
    operator() (EVP_MAC_CTX* c) const noexcept {EVP_MAC_CTX_free (c);}
  };

  using mac_ctx = std::unique_ptr<EVP_MAC_CTX, mac_ctx_deleter>;

  struct kdf_deleter
  {
    void
    operator() (EVP_KDF* k) const noexcept {EVP_KDF_free (k);}
  };

  using kdf = std::unique_ptr<EVP_KDF, kdf_deleter>;

  struct kdf_ctx_deleter
  {
    void
    operator() (EVP_KDF_CTX* c) const noexcept {EVP_KDF_CTX_free (c);}
  };

  using kdf_ctx = std::unique_ptr<EVP_KDF_CTX, kdf_ctx_deleter>;

  struct pkey_ctx_deleter
  {
    void
    operator() (EVP_PKEY_CTX* c) const noexcept {EVP_PKEY_CTX_free (c);}
  };

  using pkey_ctx = std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_deleter>;

  struct bignum_deleter
  {
    void
    operator() (BIGNUM* n) const noexcept {BN_free (n);}
  };

  using bignum = std::unique_ptr<BIGNUM, bignum_deleter>;
}
