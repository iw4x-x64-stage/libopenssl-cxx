// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>  // size_t
#include <istream>
#include <string_view>

#include <openssl/types.h>

#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Message digest algorithm, such as SHA2-256, fetched from the providers
  // loaded into OpenSSL's default library context.
  //
  // Fetching an algorithm means looking it up by name in the providers,
  // which OpenSSL recommends doing once and then reusing the result. So
  // keep the object around if the same algorithm is used repeatedly. The
  // object never changes once fetched and so can be shared between threads.
  // Copying it is cheap since OpenSSL counts the references to an algorithm
  // and we only add one.
  //
  // Note that the only operations on a moved-from object are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT digest_algorithm
  {
  public:
    // Fetch the algorithm by name (for example, "SHA2-256" or its alias
    // "SHA256") using the property query, if any (for example, "fips=yes").
    // Throw error if no loaded provider implements the algorithm.
    //
    // Note that the constructor is not explicit, so that a name can be passed
    // where an algorithm is expected, for example, digest ("SHA256", d). Each
    // such conversion fetches the algorithm anew.
    //
    digest_algorithm (const char* name, const char* properties = nullptr);

    // Return the algorithm's name as the provider spells it, which may differ
    // from the name passed to the constructor (for example, "SHA2-256" for
    // "SHA256").
    //
    const char*
    name () const noexcept;

    // Return the property query used to fetch the algorithm, which is empty
    // if there was none. The functions that take the algorithm fetch what
    // they need for it with the same query, for example, hkdf() the HKDF
    // implementation.
    //
    const std::string&
    properties () const noexcept {return properties_;}

    // Return the digest size in bytes, or 0 if the algorithm is an
    // extendable-output function (XOF), such as SHAKE256, whose output is as
    // long as the caller asks.
    //
    std::size_t
    size () const noexcept;

    // Return the algorithm's block size in bytes. HMAC, for example, pads its
    // key to a whole block.
    //
    std::size_t
    block_size () const noexcept;

    // Return true if the algorithm is an extendable-output function.
    //
    bool
    xof () const noexcept;

    const EVP_MD*
    native_handle () const noexcept {return md_;}

    digest_algorithm (const digest_algorithm&);
    digest_algorithm (digest_algorithm&&) noexcept;
    digest_algorithm& operator= (const digest_algorithm&);
    digest_algorithm& operator= (digest_algorithm&&) noexcept;

    ~digest_algorithm ();

  private:
    EVP_MD*     md_;
    std::string properties_;
  };

  // Incremental calculation of a message digest.
  //
  // The context takes the data in parts of any size and the result is the
  // same however the data is split into parts. Once finished, the context
  // can only be reset. Copying the context copies its state, which is useful
  // for digests of several data sets that start with the same part. For
  // example:
  //
  // digest_context c ("SHA2-256");
  // c.append ("Hello, ");
  //
  // digest_context w (c);
  // w.append ("World!");
  //
  // c.append ("Moon!");
  //
  // string m (c.finish ()); // Digest of "Hello, Moon!".
  // string d (w.finish ()); // Digest of "Hello, World!".
  //
  // Note that the only operations on a moved-from context are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT digest_context
  {
  public:
    explicit
    digest_context (const digest_algorithm&);

    // Append the next part of the data.
    //
    void
    append (std::string_view);

    // Append the data that the stream reads until its end.
    //
    // The stream must have the badbit exception enabled, which is how a read
    // error is reported, and the failbit exception disabled, because reading
    // the last part sets failbit.
    //
    void
    append (std::istream&);

    // Finish the calculation and return the digest. The algorithm must not
    // be an extendable-output function, which needs the output size (see
    // below).
    //
    std::string
    finish ();

    // Finish the calculation and return the first n bytes of the output.
    // The algorithm must be an extendable-output function and n must not be
    // 0.
    //
    std::string
    finish (std::size_t n);

    // Return true if the calculation is finished.
    //
    bool
    finished () const noexcept {return finished_;}

    // Reset to the state after construction, to calculate the digest of
    // other data with the same algorithm.
    //
    void
    reset ();

    const digest_algorithm&
    algorithm () const noexcept {return algorithm_;}

    EVP_MD_CTX*
    native_handle () const noexcept {return ctx_;}

    digest_context (const digest_context&);
    digest_context (digest_context&&) noexcept;
    digest_context& operator= (const digest_context&);
    digest_context& operator= (digest_context&&) noexcept;

    ~digest_context ();

  private:
    digest_algorithm algorithm_;
    EVP_MD_CTX*      ctx_;
    bool             finished_;
  };

  // Return the digest of the whole data. The algorithm must not be an
  // extendable-output function.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  digest (const digest_algorithm&, std::string_view);
}
