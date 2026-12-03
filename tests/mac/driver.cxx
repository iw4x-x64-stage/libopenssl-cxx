// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <cstdio>    // stdin
#include <sstream>
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <optional>
#include <algorithm> // max()
#include <string_view>

#ifdef _WIN32
#  include <io.h>    // _setmode(), _fileno()
#  include <fcntl.h> // _O_BINARY
#endif

#include <libopenssl-cxx/mac.hxx>
#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/cipher.hxx>
#include <libopenssl-cxx/digest.hxx>
#include <libopenssl-cxx/memory.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

namespace
{
  // Return the bytes that the hex digits make up, ignoring whitespace.
  //
  string
  unhex (string_view s)
  {
    string r;
    istringstream is {string (s)};

    for (string f; is >> f; )
    {
      assert (f.size () % 2 == 0);

      for (size_t i (0); i != f.size (); i += 2)
        r += static_cast<char> (stoul (f.substr (i, 2), nullptr, 16));
    }

    return r;
  }
}

// Usage: argv[0] [<options>] <algorithm> <key>
//
// Calculate the code of stdin with the MAC algorithm and the hex key, and
// print it in hex, 32 bytes per line. Also check that a context copy made
// halfway through the data calculates the same code, that so does mac(),
// and that so does the context after a reset.
//
// --digest <name>
//
//   Build the MAC on the digest.
//
// --cipher <name>
//
//   Build the MAC on the cipher.
//
// --hex
//
//   Read the data from stdin in hex (as is by default).
//
// --chunk <n>
//
//   Append the data n bytes at a time (all at once by default).
//
// --no-reset
//
//   Don't reset the context, for an algorithm that takes a one-time key
//   (Poly1305).
//
int
main (int argc, char* argv[])
{
  optional<digest_algorithm> md;
  optional<cipher_algorithm> cipher;
  bool hex (false);
  optional<size_t> chunk;
  bool reset (true);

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

      if (a == "--hex")
        hex = true;
      else if (a == "--no-reset")
        reset = false;
      else
      {
        assert (i + 1 != argc);
        const char* v (argv[++i]);

        if (a == "--digest")
          md.emplace (v);
        else if (a == "--cipher")
          cipher.emplace (v);
        else if (a == "--chunk")
          chunk = stoul (v);
        else
          assert (false);
      }
    }

    assert (i + 2 == argc);

    const mac_algorithm a (argv[i]);
    const string key (unhex (argv[i + 1]));

    string d (istreambuf_iterator<char> (cin), {});

    if (hex)
      d = unhex (d);

    auto start ([&a, &md, &cipher, &key] ()
    {
      return md     ? mac_context (a, *md, key)     :
             cipher ? mac_context (a, *cipher, key) :
                      mac_context (a, key);
    });

    const size_t n (chunk ? *chunk : max<size_t> (d.size (), 1));

    // Copy the context before the first part that starts in the second half
    // of the data (see the digest test for details).
    //
    mac_context c (start ());
    optional<mac_context> h;
    size_t m (0);

    for (size_t p (0); p < d.size (); p += n)
    {
      if (!h && p >= d.size () / 2)
      {
        h = c;
        m = p;
      }

      c.append (string_view (d).substr (p, n));
    }

    const string r (c.finish ());
    assert (r.size () == c.size () && c.finished ());

    if (!h)
      h = start ();

    h->append (string_view (d).substr (m));
    assert (constant_time_equal (h->finish (), r));

    assert ((md     ? mac (a, *md, key, d)     :
             cipher ? mac (a, *cipher, key, d) :
                      mac (a, key, d)) == r);

    if (reset)
    {
      c.reset ();
      c.append (d);
      assert (c.finish () == r);
    }

    for (size_t p (0); p != r.size (); ++p)
    {
      print ("{:02x}", static_cast<unsigned char> (r[p]));

      if ((p + 1) % 32 == 0 || p + 1 == r.size ())
        println ();
    }
  }
  catch (const error& e)
  {
    println (cerr, "error: {}", e.what ());
    return 1;
  }
}
