// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <span>
#include <print>
#include <string>
#include <cstddef>     // size_t
#include <string_view>

#include <libopenssl-cxx/random.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

// Usage: argv[0] [--private] [--buffer] <n>
//
// Generate n random bytes twice and print the first ones in hex. Also check
// that the two differ, unless they are too short to tell.
//
// --private
//
//   Use the private generator (the public one by default).
//
// --buffer
//
//   Fill a buffer (return a string by default).
//
int
main (int argc, char* argv[])
{
  bool priv (false);
  bool buffer (false);
  size_t n (0);

  for (int i (1); i != argc; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--private")
      priv = true;
    else if (a == "--buffer")
      buffer = true;
    else
    {
      assert (i + 1 == argc);
      n = stoul (argv[i]);
    }
  }

  auto generate ([priv, buffer, n] ()
  {
    if (!buffer)
      return priv ? private_random_bytes (n) : random_bytes (n);

    string r (n, '\0');

    if (priv)
      private_random_bytes (span<char> (r));
    else
      random_bytes (span<char> (r));

    return r;
  });

  const string r (generate ());

  assert (r.size () == n);
  assert (n < 16 || generate () != r);

  for (char c: r)
    print ("{:02x}", static_cast<unsigned char> (c));

  println ();
}
