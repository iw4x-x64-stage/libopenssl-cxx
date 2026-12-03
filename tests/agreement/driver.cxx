// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <print>
#include <string>
#include <cstddef>   // size_t
#include <iostream>
#include <stdexcept> // invalid_argument
#include <string_view>

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/agreement.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

namespace
{
  // Return the bytes that the hex digits make up.
  //
  string
  unhex (string_view s)
  {
    assert (s.size () % 2 == 0);

    string r;
    for (size_t i (0); i != s.size (); i += 2)
      r += static_cast<char> (stoul (string (s.substr (i, 2)), nullptr, 16));

    return r;
  }

  // Print the bytes in hex, 32 bytes per line.
  //
  void
  print_hex (string_view d)
  {
    for (size_t i (0); i != d.size (); ++i)
    {
      print ("{:02x}", static_cast<unsigned char> (d[i]));

      if ((i + 1) % 32 == 0 || i + 1 == d.size ())
        println ();
    }
  }
}

// Usage: argv[0] raw <type> <private> <peer-public>
//        argv[0] generate <type>
//        argv[0] generate-ec <curve> [<peer-curve>]
//
// raw
//
//   Agree on the secret with our raw private key of the type and the peer's
//   raw public key (both in hex). Print the secret in hex, 32 bytes per
//   line.
//
// generate
// generate-ec
//
//   Generate our and the peer's key pairs of the type or on the curve (and
//   on the peer's curve, if given), check that both sides agree on the same
//   secret, and print its size.
//
int
main (int argc, char* argv[])
{
  assert (argc >= 3);

  const string_view c (argv[1]);

  try
  {
    if (c == "raw")
    {
      assert (argc == 5);

      const pkey k (pkey::from_raw_private (argv[2], unhex (argv[3])));
      const pkey p (pkey::from_raw_public (argv[2], unhex (argv[4])));

      print_hex (shared_secret (k, p));
    }
    else
    {
      const bool ec (c == "generate-ec");
      assert (ec || (c == "generate" && argc == 3));

      const pkey k (ec
                    ? pkey::generate_ec (argv[2])
                    : pkey::generate (argv[2]));
      const pkey p (ec
                    ? pkey::generate_ec (argc == 4 ? argv[3] : argv[2])
                    : pkey::generate (argv[2]));

      // Each side only has the other's public key.
      //
      const string s (
        shared_secret (k, pkey::load_public (p.save_public ())));

      assert (shared_secret (p, pkey::load_public (k.save_public ())) == s);

      println ("{}", s.size ());
    }
  }
  catch (const error& e)
  {
    println (cerr, "error: {}", e.what ());
    return 1;
  }
  catch (const std::invalid_argument& e) // Including invalid_data.
  {
    println (cerr, "error: {}", e.what ());
    return 1;
  }
}
