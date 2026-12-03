// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/random.hxx>

#include <openssl/rand.h>

#include <libopenssl-cxx/utility.hxx>

using namespace std;

namespace openssl
{
  void
  random_bytes (span<char> b)
  {
    // Note that the strength of 0 asks for no minimum, so we get the
    // generator's strength, which is 256 bits unless OpenSSL is configured
    // otherwise.
    //
    if (RAND_bytes_ex (nullptr,
                       reinterpret_cast<unsigned char*> (b.data ()),
                       b.size (),
                       0 /* strength */) != 1)
      throw_error ("unable to generate random bytes");
  }

  string
  random_bytes (size_t n)
  {
    // Note that we cannot generate straight into the result with
    // resize_and_overwrite() since it doesn't allow the operation to throw.
    //
    string r (n, '\0');
    random_bytes (span<char> (r));
    return r;
  }

  void
  private_random_bytes (span<char> b)
  {
    if (RAND_priv_bytes_ex (nullptr,
                            reinterpret_cast<unsigned char*> (b.data ()),
                            b.size (),
                            0 /* strength */) != 1)
      throw_error ("unable to generate private random bytes");
  }

  string
  private_random_bytes (size_t n)
  {
    string r (n, '\0');
    private_random_bytes (span<char> (r));
    return r;
  }
}
