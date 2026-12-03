// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/digest.hxx>

#include <utility> // move(), exchange()

#include <openssl/evp.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  // digest_algorithm
  //

  digest_algorithm::
  digest_algorithm (const char* n, const char* p)
    : md_ (nullptr)
  {
    LIBOPENSSL_CXX_PRE (n != nullptr);

    md_ = EVP_MD_fetch (nullptr, n, p);

    if (md_ == nullptr)
      throw_error ("unable to fetch digest {}", n);

    if (p != nullptr)
      properties_ = p;
  }

  const char* digest_algorithm::
  name () const noexcept
  {
    LIBOPENSSL_CXX_PRE (md_ != nullptr);

    return EVP_MD_get0_name (md_);
  }

  size_t digest_algorithm::
  size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (md_ != nullptr);

    // Older OpenSSL versions report a default output size for an XOF, which
    // the newer ones dropped together with the default output. We report
    // none with any version, so that the caller always says how much output
    // they want.
    //
    return xof () ? 0 : static_cast<size_t> (EVP_MD_get_size (md_));
  }

  size_t digest_algorithm::
  block_size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (md_ != nullptr);

    return static_cast<size_t> (EVP_MD_get_block_size (md_));
  }

  bool digest_algorithm::
  xof () const noexcept
  {
    LIBOPENSSL_CXX_PRE (md_ != nullptr);

    return (EVP_MD_get_flags (md_) & EVP_MD_FLAG_XOF) != 0;
  }

  digest_algorithm::
  digest_algorithm (const digest_algorithm& a)
    : md_ (a.md_), properties_ (a.properties_)
  {
    if (md_ != nullptr)
      EVP_MD_up_ref (md_);
  }

  digest_algorithm::
  digest_algorithm (digest_algorithm&& a) noexcept
    : md_ (exchange (a.md_, nullptr)), properties_ (move (a.properties_))
  {
  }

  digest_algorithm& digest_algorithm::
  operator= (const digest_algorithm& a)
  {
    if (this != &a)
    {
      properties_ = a.properties_;

      if (a.md_ != nullptr)
        EVP_MD_up_ref (a.md_);

      EVP_MD_free (md_);
      md_ = a.md_;
    }

    return *this;
  }

  digest_algorithm& digest_algorithm::
  operator= (digest_algorithm&& a) noexcept
  {
    if (this != &a)
    {
      EVP_MD_free (md_);
      md_ = exchange (a.md_, nullptr);
      properties_ = move (a.properties_);
    }

    return *this;
  }

  digest_algorithm::
  ~digest_algorithm ()
  {
    EVP_MD_free (md_);
  }

  // digest_context
  //

  digest_context::
  digest_context (const digest_algorithm& a)
    : algorithm_ (a), ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr);

    md_ctx c (EVP_MD_CTX_new ());

    if (c == nullptr)
      throw_error ("unable to create digest context");

    if (EVP_DigestInit_ex2 (c.get (), a.native_handle (), nullptr) != 1)
      throw_error ("unable to initialize digest {}", a.name ());

    ctx_ = c.release ();
  }

  void digest_context::
  append (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    if (EVP_DigestUpdate (ctx_, d.data (), d.size ()) != 1)
      throw_error ("unable to update digest {}", algorithm_.name ());
  }

  void digest_context::
  append (istream& is)
  {
    LIBOPENSSL_CXX_PRE ((is.exceptions () & istream::badbit) != 0 &&
                        (is.exceptions () & istream::failbit) == 0);

    // Read until the stream ends, which reading the last part sets failbit
    // for along with eofbit. A read error throws, since badbit is enabled.
    //
    char b[16384];

    do
    {
      is.read (b, sizeof (b));
      append (string_view (b, static_cast<size_t> (is.gcount ())));
    }
    while (is.good ());
  }

  string digest_context::
  finish ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_ && !algorithm_.xof ());

    // Whatever happens, there is no going on with the calculation, so the
    // context can only be reset after this point.
    //
    finished_ = true;

    unsigned char b[EVP_MAX_MD_SIZE];
    unsigned int n;

    if (EVP_DigestFinal_ex (ctx_, b, &n) != 1)
      throw_error ("unable to finish digest {}", algorithm_.name ());

    LIBOPENSSL_CXX_ASSERT (n == algorithm_.size ());

    return string (reinterpret_cast<const char*> (b), n);
  }

  string digest_context::
  finish (size_t n)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_ && algorithm_.xof ());
    LIBOPENSSL_CXX_PRE (n != 0);

    finished_ = true;

    string r (n, '\0');

    if (EVP_DigestFinalXOF (ctx_,
                            reinterpret_cast<unsigned char*> (r.data ()),
                            n) != 1)
      throw_error ("unable to finish digest {}", algorithm_.name ());

    return r;
  }

  void digest_context::
  reset ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    if (EVP_DigestInit_ex2 (ctx_, algorithm_.native_handle (), nullptr) != 1)
      throw_error ("unable to initialize digest {}", algorithm_.name ());

    finished_ = false;
  }

  digest_context::
  digest_context (const digest_context& c)
    : algorithm_ (c.algorithm_), ctx_ (nullptr), finished_ (c.finished_)
  {
    LIBOPENSSL_CXX_PRE (c.ctx_ != nullptr);

    md_ctx x (EVP_MD_CTX_new ());

    if (x == nullptr)
      throw_error ("unable to create digest context");

    if (EVP_MD_CTX_copy_ex (x.get (), c.ctx_) != 1)
      throw_error ("unable to copy digest {} context", algorithm_.name ());

    ctx_ = x.release ();
  }

  digest_context::
  digest_context (digest_context&& c) noexcept
    : algorithm_ (move (c.algorithm_)),
      ctx_ (exchange (c.ctx_, nullptr)),
      finished_ (c.finished_)
  {
  }

  digest_context& digest_context::
  operator= (const digest_context& c)
  {
    // Copy first, so that a failure leaves us as we are.
    //
    if (this != &c)
      *this = digest_context (c);

    return *this;
  }

  digest_context& digest_context::
  operator= (digest_context&& c) noexcept
  {
    if (this != &c)
    {
      EVP_MD_CTX_free (ctx_);

      algorithm_ = move (c.algorithm_);
      ctx_       = exchange (c.ctx_, nullptr);
      finished_  = c.finished_;
    }

    return *this;
  }

  digest_context::
  ~digest_context ()
  {
    EVP_MD_CTX_free (ctx_);
  }

  string
  digest (const digest_algorithm& a, string_view d)
  {
    LIBOPENSSL_CXX_PRE (!a.xof ());

    digest_context c (a);
    c.append (d);
    return c.finish ();
  }
}
