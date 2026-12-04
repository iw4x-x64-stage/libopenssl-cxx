// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <cstdio>    // stdin
#include <fstream>
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <optional>
#include <stdexcept> // invalid_argument
#include <string_view>

#ifdef _WIN32
#  include <io.h>    // _setmode(), _fileno()
#  include <fcntl.h> // _O_BINARY
#endif

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>
#include <libopenssl-cxx/encryption.hxx>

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

  // Return the contents of the file.
  //
  string
  read_file (const char* p)
  {
    ifstream f (p, ios_base::binary);
    f.exceptions (ios_base::badbit | ios_base::failbit);

    return string (istreambuf_iterator<char> (f), {});
  }
}

// Usage: argv[0] [<options>] encrypt <key>
//        argv[0] [<options>] decrypt <key> <data>
//        argv[0] [<options>] max <key>
//
// encrypt
//
//   Encrypt stdin with the key pair's public key and print the result's
//   size. Also check that the key pair decrypts the result back to stdin.
//
// decrypt
//
//   Decrypt the hex data with the key pair and print the result.
//
// max
//
//   Print the largest data size that the key encrypts.
//
// The key is a PEM file with an RSA key pair.
//
// --digest <name>
//
//   Use OAEP with the digest algorithm.
//
// --pkcs1
//
//   Use the PKCS#1 v1.5 padding.
//
int
main (int argc, char* argv[])
{
  optional<digest_algorithm> md;
  rsa_encryption_padding pad (rsa_encryption_padding::oaep);

  // Switch stdin to binary mode since on Windows the text mode would drop
  // the CR from each CRLF in the data.
  //
#ifdef _WIN32
  _setmode (_fileno (stdin), _O_BINARY);
#endif

  cin.exceptions (ios_base::badbit);

  try
  {
    int i (1);
    for (; i != argc && argv[i][0] == '-'; ++i)
    {
      const string_view a (argv[i]);

      if (a == "--pkcs1")
        pad = rsa_encryption_padding::pkcs1;
      else
      {
        assert (a == "--digest" && i + 1 != argc);
        md.emplace (argv[++i]);
      }
    }

    assert (i + 1 < argc && !(md && pad == rsa_encryption_padding::pkcs1));

    const string_view c (argv[i++]);
    const pkey k (pkey::load_private (read_file (argv[i++])));

    if (c == "encrypt")
    {
      assert (i == argc);

      const pkey p (pkey::load_public (k.save_public ()));
      const string d (istreambuf_iterator<char> (cin), {});

      const string r (md ? encrypt (p, *md, d) : encrypt (p, d, pad));

      assert ((md ? decrypt (k, *md, r) : decrypt (k, r, pad)) == d);

      println ("{}", r.size ());
    }
    else if (c == "decrypt")
    {
      assert (i + 1 == argc);

      const string d (unhex (argv[i]));
      print ("{}", md ? decrypt (k, *md, d) : decrypt (k, d, pad));
    }
    else
    {
      assert (c == "max" && i == argc);

      println ("{}",
               md ? max_encrypted_size (k, *md) : max_encrypted_size (k, pad));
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
