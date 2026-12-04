// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <cstdio>    // stdin, stdout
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

  // Check that the key survives saving and loading in every format, with
  // and without a passphrase.
  //
  void
  round_trip (const pkey& k)
  {
    const string p (k.save_public ());

    for (key_format f: {key_format::pem, key_format::der})
    {
      assert (pkey::load_public (k.save_public (f)).save_public () == p);

      if (k.has_private ())
      {
        const string s (k.save_private (f));
        const pkey x (pkey::load_private (s));

        assert (x.has_private () && x.save_private (f) == s);

        const pkey e (pkey::load_private (k.save_private (f, "secret"),
                                          "secret"));

        assert (e.has_private () && e.save_private (f) == s);
      }
    }
  }
}

// Usage: argv[0] generate <type>
//        argv[0] generate-ec <curve>
//        argv[0] generate-rsa <bits>
//        argv[0] load-private [--passphrase <passphrase>]
//        argv[0] load-public
//        argv[0] raw-public <type> <hex> [<curve>]
//        argv[0] rsa-public <modulus> <exponent>
//        argv[0] raw-private <type> <hex>
//        argv[0] save-private [--der] [--passphrase <passphrase>]
//        argv[0] save-public [--der]
//
// Get a key in the way that the command says and print the line
//
// <type> <bits> <security-bits> private|public
//
// followed by the raw public key in hex, 32 bytes per line, if the type has
// one. An RSA key has none, so rsa-public prints its public key in PEM. Also
// check that the key survives saving and loading. The load and save
// commands read the PEM or DER of the key from stdin and the save commands
// print the result of saving it in place of the above.
//
int
main (int argc, char* argv[])
{
  assert (argc >= 2);

  const string_view c (argv[1]);

  optional<string> passphrase;
  key_format format (key_format::pem);
  int i (2);

  for (; i != argc && argv[i][0] == '-'; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--der")
      format = key_format::der;
    else
    {
      assert (a == "--passphrase" && i + 1 != argc);
      passphrase = argv[++i];
    }
  }

  // Switch the standard streams to binary mode since on Windows the text
  // mode would drop the CR from each CRLF in the DER that we read and add
  // one before each LF in the DER that we write.
  //
#ifdef _WIN32
  _setmode (_fileno (stdin),  _O_BINARY);
  _setmode (_fileno (stdout), _O_BINARY);
#endif

  cin.exceptions (ios_base::badbit);

  try
  {
    auto input ([] ()
    {
      return string (istreambuf_iterator<char> (cin), {});
    });

    auto load_private ([&input, &passphrase] ()
    {
      const string d (input ());

      return passphrase
             ? pkey::load_private (d, *passphrase)
             : pkey::load_private (d);
    });

    if (c == "save-private")
    {
      const pkey k (load_private ());

      print ("{}",
             passphrase
             ? k.save_private (format, *passphrase)
             : k.save_private (format));
    }
    else if (c == "save-public")
      print ("{}", pkey::load_public (input ()).save_public (format));
    else
    {
      auto get ([&c, &argc, &argv, &i, &input, &load_private] ()
      {
        if (c == "generate")
          return pkey::generate (argv[i]);
        else if (c == "generate-ec")
          return pkey::generate_ec (argv[i]);
        else if (c == "generate-rsa")
          return pkey::generate_rsa (stoul (argv[i]));
        else if (c == "load-private")
          return load_private ();
        else if (c == "load-public")
          return pkey::load_public (input ());
        else if (c == "raw-public")
          return pkey::from_raw_public (argv[i],
                                        unhex (argv[i + 1]),
                                        i + 2 != argc ? argv[i + 2] : nullptr);
        else if (c == "rsa-public")
          return pkey::from_rsa_public (unhex (argv[i]), unhex (argv[i + 1]));
        else
        {
          assert (c == "raw-private");
          return pkey::from_raw_private (argv[i], unhex (argv[i + 1]));
        }
      });

      const pkey k (get ());

      round_trip (k);

      println ("{} {} {} {}",
               k.type_name (),
               k.bits (),
               k.security_bits (),
               k.has_private () ? "private" : "public");

      assert (k.is_a (k.type_name ()));

      if (!k.is_a ("RSA"))
        print_hex (k.raw_public ());
      else if (c == "rsa-public")
        print ("{}", k.save_public ());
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
