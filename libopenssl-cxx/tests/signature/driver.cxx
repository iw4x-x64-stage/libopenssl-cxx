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
#include <algorithm> // max()
#include <string_view>

#ifdef _WIN32
#  include <io.h>    // _setmode(), _fileno()
#  include <fcntl.h> // _O_BINARY
#endif

#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>
#include <libopenssl-cxx/signature.hxx>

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

// Usage: argv[0] [<options>] sign <key>
//        argv[0] [<options>] verify <key> <signature>
//        argv[0] raw <signature> <n>
//        argv[0] der <signature>
//
// sign
//
//   Sign stdin with the key pair and print the signature in hex, 32 bytes
//   per line. Also check that the signature verifies with the public key,
//   with the whole-data function and in parts, and that it doesn't verify
//   for other data. For an EC key also check that it still verifies after
//   converting it to the raw form and back.
//
// verify
//
//   Verify the hex signature of stdin with the key, which may be a key pair
//   or a public key, and print true or false.
//
// raw
//
//   Convert the hex DER ECDSA signature into the raw form with numbers of n
//   bytes and print it in hex.
//
// der
//
//   Convert the hex raw ECDSA signature into DER and print it in hex.
//
// The key is a file with the PEM of the key unless --raw-private is given.
//
// --raw-private <type>
//
//   The key is the raw private key of the type in hex.
//
// --public
//
//   The key file has the PEM of a public key.
//
// --digest <name>
//
//   Sign the digest of the data with the digest algorithm.
//
// --pss
//
//   Use the PSS padding for an RSA key.
//
// --chunk <n>
//
//   Sign and verify in parts of n bytes, which requires --digest.
//
int
main (int argc, char* argv[])
{
  const char* raw_type (nullptr);
  bool pub (false);
  optional<digest_algorithm> md;
  rsa_padding pad (rsa_padding::pkcs1);
  optional<size_t> chunk;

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

      if (a == "--public")
        pub = true;
      else if (a == "--pss")
        pad = rsa_padding::pss;
      else
      {
        assert (i + 1 != argc);
        const char* v (argv[++i]);

        if (a == "--raw-private")
          raw_type = v;
        else if (a == "--digest")
          md.emplace (v);
        else if (a == "--chunk")
          chunk = stoul (v);
        else
          assert (false);
      }
    }

    assert (i != argc && (!chunk || md));

    const string_view c (argv[i++]);

    if (c == "raw")
    {
      assert (i + 2 == argc);
      print_hex (ecdsa_raw_signature (unhex (argv[i]), stoul (argv[i + 1])));
    }
    else if (c == "der")
    {
      assert (i + 1 == argc);
      print_hex (ecdsa_der_signature (unhex (argv[i])));
    }
    else
    {
      assert (i != argc);

      const pkey k (
        raw_type != nullptr
        ? pkey::from_raw_private (raw_type, unhex (argv[i]))
        : pub
          ? pkey::load_public (read_file (argv[i]))
          : pkey::load_private (read_file (argv[i])));

      const string d (istreambuf_iterator<char> (cin), {});
      const size_t n (chunk ? *chunk : max<size_t> (d.size (), 1));

      auto check ([&k, &md, pad, n] (string_view data, string_view s)
      {
        const bool r (md
                      ? verify (k, *md, data, s, pad)
                      : verify (k, data, s));

        if (md)
        {
          verifier v (k, *md, pad);

          for (size_t p (0); p < data.size (); p += n)
            v.append (data.substr (p, n));

          assert (v.finish (s) == r);
        }

        return r;
      });

      if (c == "sign")
      {
        assert (i + 1 == argc);

        string s;

        if (chunk)
        {
          signer g (k, *md, pad);

          for (size_t p (0); p < d.size (); p += n)
            g.append (string_view (d).substr (p, n));

          s = g.finish ();
        }
        else
          s = md ? sign (k, *md, d, pad) : sign (k, d);

        const pkey p (pkey::load_public (k.save_public ()));

        assert (check (d, s));
        assert (!check (d + 'x', s));

        assert (md ? verify (p, *md, d, s, pad) : verify (p, d, s));

        if (k.is_a ("EC"))
        {
          const size_t m ((k.bits () + 7) / 8);
          assert (check (d, ecdsa_der_signature (ecdsa_raw_signature (s, m))));
        }

        print_hex (s);
      }
      else
      {
        assert (c == "verify" && i + 2 == argc);
        println ("{}", check (d, unhex (argv[i + 1])));
      }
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
