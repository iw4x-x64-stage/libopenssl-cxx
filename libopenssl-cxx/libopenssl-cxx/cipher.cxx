// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/cipher.hxx>

#include <cstring>    // memcpy()
#include <utility>    // move(), exchange()
#include <algorithm>  // min(), ranges::copy()
#include <functional> // less_equal

#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/core_names.h>

#include <libopenssl-cxx/utility.hxx>
#include <libopenssl-cxx/contract.hxx>

using namespace std;

namespace openssl
{
  namespace
  {
    // Largest part of the data that we pass to OpenSSL at once, which takes
    // the sizes as int. We keep it a multiple of any block size, so that
    // splitting the data into such parts makes no difference to the output
    // bound.
    //
    constexpr size_t max_part (size_t (1) << 30);

    // Largest tag size of an authenticated mode.
    //
    constexpr size_t max_tag (EVP_MAX_AEAD_TAG_LENGTH);

    // Return true if the algorithm is a block mode as far as the data size
    // goes, which only ECB and CBC are. OCB, for example, reports its
    // cipher's block size but takes data of any size.
    //
    bool
    block_mode (const cipher_algorithm& a) noexcept
    {
      const int m (EVP_CIPHER_get_mode (a.native_handle ()));
      return m == EVP_CIPH_ECB_MODE || m == EVP_CIPH_CBC_MODE;
    }
  }

  // cipher_algorithm
  //

  cipher_algorithm::
  cipher_algorithm (const char* n, const char* p)
    : cipher_ (nullptr)
  {
    LIBOPENSSL_CXX_PRE (n != nullptr);

    cipher_ = EVP_CIPHER_fetch (nullptr, n, p);

    if (cipher_ == nullptr)
      throw_error ("unable to fetch cipher {}", n);

    if (p != nullptr)
      properties_ = p;
  }

  const char* cipher_algorithm::
  name () const noexcept
  {
    LIBOPENSSL_CXX_PRE (cipher_ != nullptr);

    return EVP_CIPHER_get0_name (cipher_);
  }

  size_t cipher_algorithm::
  key_size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (cipher_ != nullptr);

    return static_cast<size_t> (EVP_CIPHER_get_key_length (cipher_));
  }

  size_t cipher_algorithm::
  iv_size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (cipher_ != nullptr);

    return static_cast<size_t> (EVP_CIPHER_get_iv_length (cipher_));
  }

  size_t cipher_algorithm::
  block_size () const noexcept
  {
    LIBOPENSSL_CXX_PRE (cipher_ != nullptr);

    return static_cast<size_t> (EVP_CIPHER_get_block_size (cipher_));
  }

  bool cipher_algorithm::
  aead () const noexcept
  {
    LIBOPENSSL_CXX_PRE (cipher_ != nullptr);

    return (EVP_CIPHER_get_flags (cipher_) & EVP_CIPH_FLAG_AEAD_CIPHER) != 0;
  }

  cipher_algorithm::
  cipher_algorithm (const cipher_algorithm& a)
    : cipher_ (a.cipher_), properties_ (a.properties_)
  {
    if (cipher_ != nullptr)
      EVP_CIPHER_up_ref (cipher_);
  }

  cipher_algorithm::
  cipher_algorithm (cipher_algorithm&& a) noexcept
    : cipher_ (exchange (a.cipher_, nullptr)),
      properties_ (move (a.properties_))
  {
  }

  cipher_algorithm& cipher_algorithm::
  operator= (const cipher_algorithm& a)
  {
    if (this != &a)
    {
      properties_ = a.properties_;

      if (a.cipher_ != nullptr)
        EVP_CIPHER_up_ref (a.cipher_);

      EVP_CIPHER_free (cipher_);
      cipher_ = a.cipher_;
    }

    return *this;
  }

  cipher_algorithm& cipher_algorithm::
  operator= (cipher_algorithm&& a) noexcept
  {
    if (this != &a)
    {
      EVP_CIPHER_free (cipher_);
      cipher_ = exchange (a.cipher_, nullptr);
      properties_ = move (a.properties_);
    }

    return *this;
  }

  cipher_algorithm::
  ~cipher_algorithm ()
  {
    EVP_CIPHER_free (cipher_);
  }

  // cipher_context
  //

  cipher_context::
  cipher_context (const cipher_algorithm& a,
                  cipher_direction d,
                  string_view key,
                  string_view iv,
                  cipher_padding p)
    : algorithm_ (a),
      ctx_ (nullptr),
      direction_ (d),
      padding_ (p),
      size_ (0),
      written_ (0),
      updated_ (false),
      tag_set_ (false),
      finished_ (false)
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr);

    const EVP_CIPHER* c (a.native_handle ());

    // See the class description for the reasons.
    //
    LIBOPENSSL_CXX_PRE_MSG (EVP_CIPHER_get_mode (c) != EVP_CIPH_CCM_MODE &&
                            EVP_CIPHER_get_mode (c) != EVP_CIPH_SIV_MODE &&
                            EVP_CIPHER_get_mode (c) != EVP_CIPH_WRAP_MODE,
                            "unsupported cipher mode");

    // A cipher whose key size varies says so with a flag and the key size
    // that it reports is only the default.
    //
    const bool vkey ((EVP_CIPHER_get_flags (c) &
                      EVP_CIPH_VARIABLE_LENGTH) != 0);

    LIBOPENSSL_CXX_PRE (vkey || key.size () == a.key_size ());

    cipher_ctx x (EVP_CIPHER_CTX_new ());

    if (x == nullptr)
      throw_error ("unable to create cipher context");

    ctx_ = x.get ();

    // Set up the context in two steps, since a key size other than the
    // default has to be set before the key. The first step sets the cipher
    // and the key size, and the second one the key. The IV comes last, from
    // set_iv(), which also takes care of its size.
    //
    const int enc (d == cipher_direction::encrypt ? 1 : 0);

    size_t key_size (key.size ());

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_size_t (OSSL_CIPHER_PARAM_KEYLEN, &key_size),
      OSSL_PARAM_construct_end ()};

    if (EVP_CipherInit_ex2 (ctx_,
                            c,
                            nullptr /* key */,
                            nullptr /* iv */,
                            enc,
                            key.size () != a.key_size () ? ps : nullptr) != 1)
      throw_error ("unable to initialize cipher {}", a.name ());

    if (EVP_CipherInit_ex2 (ctx_, nullptr, bytes (key), nullptr, enc, nullptr)
        != 1)
      throw_error ("unable to set cipher {} key", a.name ());

    if (p == cipher_padding::none)
      EVP_CIPHER_CTX_set_padding (ctx_, 0);

    set_iv (iv);

    x.release ();
  }

  void cipher_context::
  set_iv (string_view iv)
  {
    const size_t n (
      static_cast<size_t> (EVP_CIPHER_CTX_get_iv_length (ctx_)));

    LIBOPENSSL_CXX_PRE (iv.size () == n ||
                        (algorithm_.aead () && !iv.empty ()));

    // An authenticated mode takes the IV size as a parameter, which must be
    // set before the IV, since setting the IV takes as many bytes as the
    // current size says.
    //
    if (iv.size () != n)
    {
      size_t s (iv.size ());

      OSSL_PARAM ps[] {
        OSSL_PARAM_construct_size_t (OSSL_CIPHER_PARAM_AEAD_IVLEN, &s),
        OSSL_PARAM_construct_end ()};

      if (EVP_CIPHER_CTX_set_params (ctx_, ps) != 1)
        throw_error ("unable to set cipher {} IV size to {}",
                     algorithm_.name (),
                     s);
    }

    if (EVP_CipherInit_ex2 (ctx_,
                            nullptr,
                            nullptr,
                            n != 0 ? bytes (iv) : nullptr,
                            direction_ == cipher_direction::encrypt ? 1 : 0,
                            nullptr) != 1)
      throw_error ("unable to set cipher {} IV", algorithm_.name ());
  }

  void cipher_context::
  update_aad (string_view d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_ && !updated_);
    LIBOPENSSL_CXX_PRE (algorithm_.aead ());

    // The associated data goes through the same function as the data, only
    // without the output.
    //
    for (size_t i (0); i != d.size (); )
    {
      const size_t n (min (d.size () - i, max_part));
      int o;

      if (EVP_CipherUpdate (ctx_,
                            nullptr,
                            &o,
                            bytes (d.substr (i)),
                            static_cast<int> (n)) != 1)
        throw_error ("unable to update cipher {} associated data",
                     algorithm_.name ());

      i += n;
    }
  }

  size_t cipher_context::
  update_bound (size_t n) const noexcept
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    // A block mode holds on to the partial block at the end of the input
    // until the next call, so the output can be longer than the input by
    // less than a block. When decrypting with padding, it also holds on to
    // the last whole block, which may turn out to be the padded one, and so
    // the output can be longer by up to a whole block.
    //
    const size_t b (algorithm_.block_size ());
    return b > 1 ? n + b : n;
  }

  size_t cipher_context::
  update (string_view in, span<char> out)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);
    LIBOPENSSL_CXX_PRE (out.size () >= update_bound (in.size ()));
    LIBOPENSSL_CXX_PRE (in.empty ()                                     ||
                        out.empty ()                                    ||
                        less_equal<> () (out.data () + out.size (),
                                         in.data ())                    ||
                        less_equal<> () (in.data () + in.size (),
                                         out.data ()));

    updated_ = true;

    size_t r (0);

    for (size_t i (0); i != in.size (); )
    {
      const size_t n (min (in.size () - i, max_part));
      int o;

      if (EVP_CipherUpdate (ctx_,
                            reinterpret_cast<unsigned char*> (out.data () + r),
                            &o,
                            bytes (in.substr (i)),
                            static_cast<int> (n)) != 1)
        throw_error ("unable to update cipher {}", algorithm_.name ());

      i += n;
      r += static_cast<size_t> (o);
    }

    size_    += in.size ();
    written_ += r;

    LIBOPENSSL_CXX_ASSERT (r <= update_bound (in.size ()));
    return r;
  }

  size_t cipher_context::
  update_in_place (span<char> d)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);
    LIBOPENSSL_CXX_PRE (written_ == size_);

    updated_ = true;

    // We pass the data in parts that are a multiple of any block size (see
    // max_part), so a part never leaves a partial block behind for the next
    // one. Decryption with padding would still hold back the last block of
    // each part, so we turn the padding off for all but the last part,
    // which makes no difference since only the last block is padded. This
    // way each part's output is written where its input was.
    //
    const bool unpad (direction_ == cipher_direction::decrypt &&
                      padding_ == cipher_padding::pkcs7       &&
                      block_mode (algorithm_)                 &&
                      d.size () > max_part);

    if (unpad)
      EVP_CIPHER_CTX_set_padding (ctx_, 0);

    size_t r (0);

    for (size_t i (0); i != d.size (); )
    {
      const size_t n (min (d.size () - i, max_part));

      if (unpad && i + n == d.size ())
        EVP_CIPHER_CTX_set_padding (ctx_, 1);

      unsigned char* p (reinterpret_cast<unsigned char*> (d.data () + i));
      int o;

      if (EVP_CipherUpdate (ctx_, p, &o, p, static_cast<int> (n)) != 1)
        throw_error ("unable to update cipher {}", algorithm_.name ());

      LIBOPENSSL_CXX_ASSERT (i + n == d.size () ||
                             static_cast<size_t> (o) == n);

      i += n;
      r += static_cast<size_t> (o);
    }

    size_    += d.size ();
    written_ += r;

    LIBOPENSSL_CXX_ASSERT (r <= d.size ());
    return r;
  }

  size_t cipher_context::
  finish (span<char> out)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);
    LIBOPENSSL_CXX_PRE (out.size () >= finish_bound ());
    LIBOPENSSL_CXX_PRE (direction_ == cipher_direction::encrypt ||
                        !algorithm_.aead ()                     ||
                        tag_set_);

    const bool dec (direction_ == cipher_direction::decrypt);

    // Whatever happens, there is no going on with the operation, so the
    // context can only be reset after this point.
    //
    finished_ = true;

    // Check the data size of a block mode ourselves, so that we can tell
    // the caller's fault from the data's. Note that with padding the
    // ciphertext is at least one block.
    //
    if (block_mode (algorithm_))
    {
      const size_t b (algorithm_.block_size ());

      if (dec && (size_ % b != 0 ||
                  (padding_ == cipher_padding::pkcs7 && size_ == 0)))
        throw invalid_data (
          "ciphertext of {} bytes is not a whole number of {}-byte blocks",
          size_,
          b);

      if (!dec && padding_ == cipher_padding::none && size_ % b != 0)
        throw invalid_argument (
          "data of {} bytes is not a whole number of {}-byte blocks",
          size_,
          b);
    }

    int o;

    if (EVP_CipherFinal_ex (ctx_,
                            reinterpret_cast<unsigned char*> (out.data ()),
                            &o) != 1)
    {
      if (!dec)
        throw_error ("unable to finish cipher {}", algorithm_.name ());

      // With the size checked above, decryption can only fail because the
      // data is invalid. Note that we have to clear the error queue ourselves.
      //
      ERR_clear_error ();

      if (algorithm_.aead ())
        throw invalid_data ("authentication tag mismatch");

      throw invalid_data ("invalid padding");
    }

    written_ += static_cast<size_t> (o);

    LIBOPENSSL_CXX_ASSERT (static_cast<size_t> (o) <= out.size ());
    return static_cast<size_t> (o);
  }

  size_t cipher_context::
  finish_bound () const noexcept
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    // What is still to come is the input that the context holds back,
    // which the padding completes to a whole number of blocks when
    // encrypting.
    //
    uint64_t n (size_);

    if (direction_ == cipher_direction::encrypt &&
        padding_ == cipher_padding::pkcs7       &&
        block_mode (algorithm_))
    {
      const size_t b (algorithm_.block_size ());
      n = (n / b + 1) * b;
    }

    return finished_ ? 0 : static_cast<size_t> (n - written_);
  }

  string cipher_context::
  tag (size_t n) const
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && finished_);
    LIBOPENSSL_CXX_PRE (algorithm_.aead () &&
                        direction_ == cipher_direction::encrypt);
    LIBOPENSSL_CXX_PRE (n != 0 && n <= max_tag);

    unsigned char t[max_tag];

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_octet_string (OSSL_CIPHER_PARAM_AEAD_TAG, t, n),
      OSSL_PARAM_construct_end ()};

    if (EVP_CIPHER_CTX_get_params (ctx_, ps) != 1)
      throw_error ("unable to get cipher {} tag of {} bytes",
                   algorithm_.name (),
                   n);

    return string (reinterpret_cast<const char*> (t), n);
  }

  void cipher_context::
  set_tag (string_view t)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr && !finished_);
    LIBOPENSSL_CXX_PRE (algorithm_.aead () &&
                        direction_ == cipher_direction::decrypt);
    LIBOPENSSL_CXX_PRE (!t.empty () && t.size () <= max_tag);

    // The parameter takes a non-const buffer, even though OpenSSL only reads
    // it when setting.
    //
    unsigned char b[max_tag];
    ranges::copy (t, b);

    OSSL_PARAM ps[] {
      OSSL_PARAM_construct_octet_string (OSSL_CIPHER_PARAM_AEAD_TAG,
                                         b,
                                         t.size ()),
      OSSL_PARAM_construct_end ()};

    if (EVP_CIPHER_CTX_set_params (ctx_, ps) != 1)
      throw_error ("unable to set cipher {} tag of {} bytes",
                   algorithm_.name (),
                   t.size ());

    tag_set_ = true;
  }

  void cipher_context::
  reset (string_view iv)
  {
    LIBOPENSSL_CXX_PRE (ctx_ != nullptr);

    // Mark the context finished until the IV is set, so that a failure
    // leaves it resettable only.
    //
    finished_ = true;

    set_iv (iv);

    size_     = 0;
    written_  = 0;
    updated_  = false;
    tag_set_  = false;
    finished_ = false;
  }

  cipher_context::
  cipher_context (cipher_context&& c) noexcept
    : algorithm_ (move (c.algorithm_)),
      ctx_ (exchange (c.ctx_, nullptr)),
      direction_ (c.direction_),
      padding_ (c.padding_),
      size_ (c.size_),
      written_ (c.written_),
      updated_ (c.updated_),
      tag_set_ (c.tag_set_),
      finished_ (c.finished_)
  {
  }

  cipher_context& cipher_context::
  operator= (cipher_context&& c) noexcept
  {
    if (this != &c)
    {
      EVP_CIPHER_CTX_free (ctx_);

      algorithm_ = move (c.algorithm_);
      ctx_       = exchange (c.ctx_, nullptr);
      direction_ = c.direction_;
      padding_   = c.padding_;
      size_      = c.size_;
      written_   = c.written_;
      updated_   = c.updated_;
      tag_set_   = c.tag_set_;
      finished_  = c.finished_;
    }

    return *this;
  }

  cipher_context::
  ~cipher_context ()
  {
    EVP_CIPHER_CTX_free (ctx_);
  }

  // Whole data.
  //

  namespace
  {
    // Run the whole data through the context and return the output.
    //
    string
    transform (cipher_context& c, string_view d)
    {
      const size_t b (c.algorithm ().block_size ());

      string r (c.update_bound (d.size ()) + b, '\0');

      size_t n (c.update (d, r));
      n += c.finish (span<char> (r).subspan (n));

      r.resize (n);
      return r;
    }
  }

  string
  encrypt (const cipher_algorithm& a,
           string_view key,
           string_view iv,
           string_view d,
           cipher_padding p)
  {
    LIBOPENSSL_CXX_PRE (!a.aead ());

    cipher_context c (a, cipher_direction::encrypt, key, iv, p);
    return transform (c, d);
  }

  string
  decrypt (const cipher_algorithm& a,
           string_view key,
           string_view iv,
           string_view d,
           cipher_padding p)
  {
    LIBOPENSSL_CXX_PRE (!a.aead ());

    cipher_context c (a, cipher_direction::decrypt, key, iv, p);
    return transform (c, d);
  }

  string
  seal (const cipher_algorithm& a,
        string_view key,
        string_view iv,
        string_view aad,
        string_view d,
        size_t tag_size)
  {
    LIBOPENSSL_CXX_PRE (a.aead ());
    LIBOPENSSL_CXX_PRE (tag_size != 0 && tag_size <= max_tag);

    cipher_context c (a, cipher_direction::encrypt, key, iv);
    c.update_aad (aad);

    string r (transform (c, d));
    r += c.tag (tag_size);
    return r;
  }

  string
  open (const cipher_algorithm& a,
        string_view key,
        string_view iv,
        string_view aad,
        string_view s,
        size_t tag_size)
  {
    LIBOPENSSL_CXX_PRE (a.aead ());
    LIBOPENSSL_CXX_PRE (tag_size != 0 && tag_size <= max_tag);

    if (s.size () < tag_size)
      throw invalid_data (
        "sealed data of {} bytes is shorter than its {}-byte tag",
        s.size (),
        tag_size);

    cipher_context c (a, cipher_direction::decrypt, key, iv);
    c.update_aad (aad);
    c.set_tag (s.substr (s.size () - tag_size));

    return transform (c, s.substr (0, s.size () - tag_size));
  }

  size_t
  encrypted_size (const cipher_algorithm& a,
                  size_t n,
                  cipher_padding p) noexcept
  {
    LIBOPENSSL_CXX_PRE (a.native_handle () != nullptr);

    if (p == cipher_padding::pkcs7 && block_mode (a))
    {
      const size_t b (a.block_size ());
      return (n / b + 1) * b;
    }

    return n;
  }

  size_t
  encrypt_in_place (const cipher_algorithm& a,
                    string_view key,
                    string_view iv,
                    span<char> b,
                    size_t n,
                    cipher_padding p)
  {
    LIBOPENSSL_CXX_PRE (!a.aead ());
    LIBOPENSSL_CXX_PRE (n <= b.size ());
    LIBOPENSSL_CXX_PRE (encrypted_size (a, n, p) <= b.size ());

    cipher_context c (a, cipher_direction::encrypt, key, iv, p);

    size_t r (c.update_in_place (b.first (n)));
    r += c.finish (b.subspan (r));
    return r;
  }

  size_t
  decrypt_in_place (const cipher_algorithm& a,
                    string_view key,
                    string_view iv,
                    span<char> d,
                    cipher_padding p)
  {
    LIBOPENSSL_CXX_PRE (!a.aead ());

    cipher_context c (a, cipher_direction::decrypt, key, iv, p);

    size_t r (c.update_in_place (d));
    r += c.finish (d.subspan (r));
    return r;
  }

  size_t
  seal_in_place (const cipher_algorithm& a,
                 string_view key,
                 string_view iv,
                 string_view aad,
                 span<char> b,
                 size_t n,
                 size_t tag_size)
  {
    LIBOPENSSL_CXX_PRE (a.aead ());
    LIBOPENSSL_CXX_PRE (tag_size != 0 && tag_size <= max_tag);
    LIBOPENSSL_CXX_PRE (n <= b.size () && tag_size <= b.size () - n);

    cipher_context c (a, cipher_direction::encrypt, key, iv);
    c.update_aad (aad);

    size_t r (c.update_in_place (b.first (n)));
    r += c.finish (b.subspan (r));

    LIBOPENSSL_CXX_ASSERT (r == n);

    const string t (c.tag (tag_size));
    memcpy (b.data () + n, t.data (), t.size ());
    return n + tag_size;
  }

  size_t
  open_in_place (const cipher_algorithm& a,
                 string_view key,
                 string_view iv,
                 string_view aad,
                 span<char> s,
                 size_t tag_size)
  {
    LIBOPENSSL_CXX_PRE (a.aead ());
    LIBOPENSSL_CXX_PRE (tag_size != 0 && tag_size <= max_tag);

    if (s.size () < tag_size)
      throw invalid_data (
        "sealed data of {} bytes is shorter than its {}-byte tag",
        s.size (),
        tag_size);

    const size_t n (s.size () - tag_size);

    cipher_context c (a, cipher_direction::decrypt, key, iv);
    c.update_aad (aad);
    c.set_tag (string_view (s.data () + n, tag_size));

    // When finish() checks the tag, the data is already decrypted. So if we
    // fail, we wipe it on the way out, since the caller must never see data
    // that failed authentication.
    //
    struct wipe
    {
      span<char> data;
      bool       done = false;

      ~wipe () {if (!done) OPENSSL_cleanse (data.data (), data.size ());}
    } w {s.first (n)};

    size_t r (c.update_in_place (s.first (n)));
    r += c.finish (s.subspan (r, n - r));

    LIBOPENSSL_CXX_ASSERT (r == n);

    w.done = true;
    return r;
  }
}
