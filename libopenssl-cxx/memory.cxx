// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/memory.hxx>

#include <openssl/crypto.h>

using namespace std;

namespace openssl
{
  bool
  constant_time_equal (string_view x, string_view y) noexcept
  {
    return x.size () == y.size () &&
           CRYPTO_memcmp (x.data (), y.data (), x.size ()) == 0;
  }

  void
  cleanse (span<char> b) noexcept
  {
    OPENSSL_cleanse (b.data (), b.size ());
  }
}
