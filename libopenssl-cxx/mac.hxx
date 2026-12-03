// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <string_view>

#include <openssl/types.h>

#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/cipher.hxx>
#include <libopenssl-cxx/digest.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Message authentication code (MAC) algorithm, such as HMAC, fetched from
  // the providers loaded into OpenSSL's default library context.
  //
  // Some MACs are built on another algorithm, which is given separately
  // when the calculation starts (see mac_context for details). As with
  // digest_algorithm, the object is best kept around for repeated use and
  // can be shared between threads and copied cheaply (see digest_algorithm
  // for details).
  //
  // Note that the only operations on a moved-from object are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT mac_algorithm
  {
  public:
    // Fetch the algorithm by name (for example, "HMAC") using the property
    // query, if any (for example, "fips=yes"). Throw error if no loaded
    // provider implements the algorithm.
    //
    // Note that the constructor is not explicit, so that a name can be passed
    // where an algorithm is expected (see digest_algorithm for details).
    //
    mac_algorithm (const char* name, const char* properties = nullptr);

    // Return the algorithm's name as the provider spells it.
    //
    const char*
    name () const noexcept;

    // Return the property query used to fetch the algorithm, which is empty
    // if there was none.
    //
    const std::string&
    properties () const noexcept {return properties_;}

    // Return true if the algorithm is built on a digest (HMAC) and false
    // otherwise.
    //
    bool
    takes_digest () const noexcept;

    // Return true if the algorithm is built on a cipher (CMAC) and false
    // otherwise.
    //
    bool
    takes_cipher () const noexcept;

    const EVP_MAC*
    native_handle () const noexcept {return mac_;}

    mac_algorithm (const mac_algorithm&);
    mac_algorithm (mac_algorithm&&) noexcept;
    mac_algorithm& operator= (const mac_algorithm&);
    mac_algorithm& operator= (mac_algorithm&&) noexcept;

    ~mac_algorithm ();

  private:
    EVP_MAC*    mac_;
    std::string properties_;
  };

  // Incremental calculation of a message authentication code.
  //
  // The context takes the data in parts of any size and the result is the
  // same however the data is split into parts. Once finished, the context
  // can only be reset. Copying the context copies its state (see
  // digest_context for an example).
  //
  // Note that the code must be compared with the expected one in constant
  // time, since a comparison that stops at the first difference tells an
  // attacker how much of a forged code is right (see constant_time_equal()
  // for details).
  //
  // For example:
  //
  // mac_context c (mac_algorithm ("HMAC"), digest_algorithm ("SHA2-256"), k);
  // c.append ("Hello, ");
  // c.append ("World!");
  // string m (c.finish ());
  //
  // Note that the only operations on a moved-from context are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT mac_context
  {
  public:
    // Start the calculation of a MAC that is built on no other algorithm,
    // such as Poly1305 or SipHash, with the key. Throw error if the key is
    // not of a size that the algorithm takes.
    //
    mac_context (const mac_algorithm&, std::string_view key);

    // Start the calculation of a MAC that is built on a digest, such as
    // HMAC, with the key.
    //
    mac_context (const mac_algorithm&,
                 const digest_algorithm&,
                 std::string_view key);

    // Start the calculation of a MAC that is built on a cipher, such as
    // CMAC, with the key, which must be of the cipher's key size.
    //
    mac_context (const mac_algorithm&,
                 const cipher_algorithm&,
                 std::string_view key);

    // Append the next part of the data.
    //
    void
    append (std::string_view);

    // Finish the calculation and return the code.
    //
    std::string
    finish ();

    // Return the size of the code in bytes.
    //
    std::size_t
    size () const noexcept;

    // Return true if the calculation is finished.
    //
    bool
    finished () const noexcept {return finished_;}

    // Reset to the state after construction, to calculate the code of other
    // data with the same key. Throw error if the algorithm doesn't allow
    // reusing the key, which is the case for the one-time keys of Poly1305.
    //
    void
    reset ();

    const mac_algorithm&
    algorithm () const noexcept {return algorithm_;}

    EVP_MAC_CTX*
    native_handle () const noexcept {return ctx_;}

    mac_context (const mac_context&);
    mac_context (mac_context&&) noexcept;
    mac_context& operator= (const mac_context&);
    mac_context& operator= (mac_context&&) noexcept;

    ~mac_context ();

  private:
    // Create the context and start it with the key and the parameters,
    // which name the algorithm that the MAC is built on, if any.
    //
    void
    init (std::string_view key, const OSSL_PARAM*);

  private:
    mac_algorithm algorithm_;
    EVP_MAC_CTX*  ctx_;
    bool          finished_;
  };

  // Return the code of the whole data, calculated with a MAC that is built
  // on no other algorithm (see mac_context for details).
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  mac (const mac_algorithm&, std::string_view key, std::string_view data);

  // As above, but with a MAC that is built on a digest.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  mac (const mac_algorithm&,
       const digest_algorithm&,
       std::string_view key,
       std::string_view data);

  // As above, but with a MAC that is built on a cipher.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  mac (const mac_algorithm&,
       const cipher_algorithm&,
       std::string_view key,
       std::string_view data);
}
