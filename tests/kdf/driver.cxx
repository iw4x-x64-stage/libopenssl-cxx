// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <print>
#include <string>
#include <cstddef>     // size_t
#include <iostream>
#include <string_view>

#include <libopenssl-cxx/kdf.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>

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
}

// Usage: argv[0] hkdf <digest> <key> <salt> <info> <n>
//        argv[0] pbkdf2 <digest> <password> <salt> <iterations> <n>
//        argv[0] scrypt <password> <salt> <cost> <block-size> <par> <n>
//
// Derive n bytes with the function and print them in hex, 32 bytes per
// line. The HKDF arguments are in hex while the password and salt
// arguments are as is.
//
int
main (int argc, char* argv[])
{
  assert (argc >= 2);

  const string_view f (argv[1]);

  try
  {
    string r;

    if (f == "hkdf")
    {
      assert (argc == 7);

      r = hkdf (argv[2],
                unhex (argv[3]),
                unhex (argv[4]),
                unhex (argv[5]),
                stoul (argv[6]));
    }
    else if (f == "pbkdf2")
    {
      assert (argc == 7);

      r = pbkdf2 (argv[2],
                  argv[3],
                  argv[4],
                  stoull (argv[5]),
                  stoul (argv[6]));
    }
    else
    {
      assert (f == "scrypt" && argc == 8);

      r = scrypt (argv[2],
                  argv[3],
                  stoull (argv[4]),
                  static_cast<uint32_t> (stoul (argv[5])),
                  static_cast<uint32_t> (stoul (argv[6])),
                  stoul (argv[7]));
    }

    for (size_t i (0); i != r.size (); ++i)
    {
      print ("{:02x}", static_cast<unsigned char> (r[i]));

      if ((i + 1) % 32 == 0 || i + 1 == r.size ())
        println ();
    }
  }
  catch (const error& e)
  {
    println (cerr, "error: {}", e.what ());
    return 1;
  }
}
