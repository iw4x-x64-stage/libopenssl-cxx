// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/mac.hxx>

#include <utility> // move(), exchange()

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    // Return true if the MAC context takes the parameter.
    //
    bool
    settable (const EVP_MAC* m, const char* n) noexcept
    {
      return OSSL_PARAM_locate_const (EVP_MAC_settable_ctx_params (m), n) !=
             nullptr;
    }
  }

  // mac_algorithm
  //

  mac_algorithm::
  mac_algorithm (const char* n, const char* p)
    : mac_ (nullptr)
  {
    LIBOPENSSL_CXX_PRE (n != nullptr);

    mac_ = EVP_MAC_fetch (nullptr, n, p);

    if (mac_ == nullptr)
      throw_error ("unable to fetch MAC {}", n);

    if (p != nullptr)
      properties_ = p;
  }

  const char* mac_algorithm::
  name () const noexcept
  {
    LIBOPENSSL_CXX_PRE (mac_ != nullptr);

    return EVP_MAC_get0_name (mac_);
  }

  bool mac_algorithm::
  takes_digest () const noexcept
  {
    LIBOPENSSL_CXX_PRE (mac_ != nullptr);

    return settable (mac_, OSSL_MAC_PARAM_DIGEST);
  }

  bool mac_algorithm::
  takes_cipher () const noexcept
  {
    LIBOPENSSL_CXX_PRE (mac_ != nullptr);

    return settable (mac_, OSSL_MAC_PARAM_CIPHER);
  }

  mac_algorithm::
  mac_algorithm (const mac_algorithm& a)
    : mac_ (a.mac_), properties_ (a.properties_)
  {
    if (mac_ != nullptr)
      EVP_MAC_up_ref (mac_);
  }

  mac_algorithm::
  mac_algorithm (mac_algorithm&& a) noexcept
    : mac_ (exchange (a.mac_, nullptr)), properties_ (move (a.properties_))
  {
  }

  mac_algorithm& mac_algorithm::
  operator= (const mac_algorithm& a)
  {
    if (this != &a)
    {
      properties_ = a.properties_;

      if (a.mac_ != nullptr)
        EVP_MAC_up_ref (a.mac_);

      EVP_MAC_free (mac_);
      mac_ = a.mac_;
    }

    return *this;
  }

  mac_algorithm& mac_algorithm::
  operator= (mac_algorithm&& a) noexcept
  {
    if (this != &a)
    {
      EVP_MAC_free (mac_);
      mac_ = exchange (a.mac_, nullptr);
      properties_ = move (a.properties_);
    }

    return *this;
  }

  mac_algorithm::
  ~mac_algorithm ()
  {
    EVP_MAC_free (mac_);
  }

  // mac_context
  //

  mac_context::
  mac_context (const mac_algorithm& a, string_view key)
    : algorithm_ (a), ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (!a.takes_digest () && !a.takes_cipher ());

    init (key, nullptr);
  }

  mac_context::
  mac_context (const mac_algorithm& a,
               const digest_algorithm& d,
               string_view key)
    : algorithm_ (a), ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr && a.takes_digest ());
    LIBOPENSSL_CXX_PRE (d.native_handle () != nullptr);

    // The MAC fetches the digest itself, by name and with the digest's
    // property query.
    //
    // Note that the parameters take non-const strings, even though OpenSSL
    // only reads them when setting.
    //
    string n (d.name ());
    string p (d.properties ());

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_DIGEST, n.data (), 0),
      OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_PROPERTIES,
                                        p.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    // Leave the property query out if there is none.
    //
    if (p.empty ())
      ps[1] = OSSL_PARAM_construct_end ();

    init (key, ps);
  }

  mac_context::
  mac_context (const mac_algorithm& a,
               const cipher_algorithm& c,
               string_view key)
    : algorithm_ (a), ctx_ (nullptr), finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr && a.takes_cipher ());
    LIBOPENSSL_CXX_PRE (c.native_handle () != nullptr);
    LIBOPENSSL_CXX_PRE (key.size () == c.key_size ());

    // Same as for the digest above.
    //
    string n (c.name ());
    string p (c.properties ());

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_CIPHER, n.data (), 0),
      OSSL_PARAM_construct_utf8_string (OSSL_MAC_PARAM_PROPERTIES,
                                        p.data (),
                                        0),
      OSSL_PARAM_construct_end ()};

    if (p.empty ())
      ps[1] = OSSL_PARAM_construct_end ();

    init (key, ps);
  }

  void mac_context::
  init (string_view key, const OSSL_PARAM* ps)
  {
    // OpenSSL takes the algorithm as non-const, even though the context only
    // adds a reference to it.
    //
    mac_ctx c (
      EVP_MAC_CTX_new (const_cast<EVP_MAC*> (algorithm_.native_handle ())));

    if (c == nullptr)
      throw_error ("unable to create MAC {} context", algorithm_.name ());

    if (EVP_MAC_init (c.get (), bytes (key), key.size (), ps) != 1)
      throw_error ("unable to initialize MAC {}", algorithm_.name ());

    ctx_ = c.release ();
  }

  void mac_context::
  append (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    if (EVP_MAC_update (ctx_, bytes (d), d.size ()) != 1)
      throw_error ("unable to update MAC {}", algorithm_.name ());
  }

  string mac_context::
  finish ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);

    // Whatever happens, there is no going on with the calculation, so the
    // context can only be reset after this point.
    //
    finished_ = true;

    string r (size (), '\0');
    size_t n;

    if (EVP_MAC_final (ctx_,
                       reinterpret_cast<unsigned char*> (r.data ()),
                       &n,
                       r.size ()) != 1)
      throw_error ("unable to finish MAC {}", algorithm_.name ());

    LIBOPENSSL_CXX_ASSERT (n == r.size ());
    return r;
  }

  size_t mac_context::
  size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    return EVP_MAC_CTX_get_mac_size (ctx_);
  }

  void mac_context::
  reset ()
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    // Initializing without a key starts over with the one that was set,
    // which the algorithm may refuse to do.
    //
    if (EVP_MAC_init (ctx_, nullptr, 0, nullptr) != 1)
      throw_error ("unable to reinitialize MAC {}", algorithm_.name ());

    finished_ = false;
  }

  mac_context::
  mac_context (const mac_context& c)
    : algorithm_ (c.algorithm_), ctx_ (nullptr), finished_ (c.finished_)
  {
    LIBOPENSSL_CXX_PRE (c.ctx_ != nullptr);

    ctx_ = EVP_MAC_CTX_dup (c.ctx_);

    if (ctx_ == nullptr)
      throw_error ("unable to copy MAC {} context", algorithm_.name ());
  }

  mac_context::
  mac_context (mac_context&& c) noexcept
    : algorithm_ (move (c.algorithm_)),
      ctx_ (exchange (c.ctx_, nullptr)),
      finished_ (c.finished_)
  {
  }

  mac_context& mac_context::
  operator= (const mac_context& c)
  {
    // Copy first, so that a failure leaves us as we are.
    //
    if (this != &c)
      *this = mac_context (c);

    return *this;
  }

  mac_context& mac_context::
  operator= (mac_context&& c) noexcept
  {
    if (this != &c)
    {
      EVP_MAC_CTX_free (ctx_);

      algorithm_ = move (c.algorithm_);
      ctx_       = exchange (c.ctx_, nullptr);
      finished_  = c.finished_;
    }

    return *this;
  }

  mac_context::
  ~mac_context ()
  {
    EVP_MAC_CTX_free (ctx_);
  }

  string
  mac (const mac_algorithm& a, string_view key, string_view d)
  {
    mac_context c (a, key);
    c.append (d);
    return c.finish ();
  }

  string
  mac (const mac_algorithm& a,
       const digest_algorithm& m,
       string_view key,
       string_view d)
  {
    mac_context c (a, m, key);
    c.append (d);
    return c.finish ();
  }

  string
  mac (const mac_algorithm& a,
       const cipher_algorithm& m,
       string_view key,
       string_view d)
  {
    mac_context c (a, m, key);
    c.append (d);
    return c.finish ();
  }
}
