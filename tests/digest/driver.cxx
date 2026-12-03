// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <cstdio>    // stdin
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <algorithm> // max()
#include <optional>
#include <string_view>

#ifdef _WIN32
#  include <io.h>    // _setmode(), _fileno()
#  include <fcntl.h> // _O_BINARY
#endif

#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/digest.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

namespace
{
  // Finish the context, with n bytes of output if the algorithm is an XOF.
  //
  string
  finish (digest_context& c, size_t n)
  {
    return c.algorithm ().xof () ? c.finish (n) : c.finish ();
  }
}

// Usage: argv[0] [--chunk <n>] [--stream] [--xof <n>] [--info] <algorithm>
//
// Calculate the digest of stdin with the algorithm and print it in hex, 32
// bytes per line. Also check that a context copy made halfway through the
// data calculates the same digest and, unless the algorithm is an XOF, that
// so does digest().
//
// --chunk <n>
//
//   Append the data n bytes at a time (all at once by default).
//
// --stream
//
//   Append the data from stdin as a stream.
//
// --xof <n>
//
//   Print n bytes of the XOF algorithm's output.
//
// --info
//
//   Print the algorithm's name and sizes, and whether it is an XOF, in place
//   of the digest.
//
int
main (int argc, char* argv[])
{
  optional<size_t> chunk;
  bool stream (false);
  size_t xof (0);
  bool info (false);
  const char* name (nullptr);

  for (int i (1); i != argc; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--chunk")
    {
      assert (i + 1 != argc);
      chunk = stoul (argv[++i]);
    }
    else if (a == "--stream")
      stream = true;
    else if (a == "--xof")
    {
      assert (i + 1 != argc);
      xof = stoul (argv[++i]);
    }
    else if (a == "--info")
      info = true;
    else
    {
      assert (i + 1 == argc);
      name = argv[i];
    }
  }

  assert (name != nullptr && (!chunk || *chunk != 0));

  // Switch stdin to binary mode since on Windows the text mode would drop
  // the CR from each CRLF in the data.
  //
#ifdef _WIN32
  _setmode (_fileno (stdin), _O_BINARY);
#endif

  cin.exceptions (ios_base::badbit);

  try
  {
    const digest_algorithm a (name);

    if (info)
      println ("{} {} {} {}", a.name (), a.size (), a.block_size (), a.xof ());
    else
    {
      assert (a.xof () == (xof != 0));

      digest_context c (a);
      string r;

      if (stream)
      {
        c.append (cin);
        r = finish (c, xof);
      }
      else
      {
        const string d (istreambuf_iterator<char> (cin), {});
        const size_t n (chunk ? *chunk : max<size_t> (d.size (), 1));

        // Copy the context before the first part that starts in the second
        // half of the data. If there is no such part, then start the copy
        // from scratch.
        //
        optional<digest_context> h;
        size_t m (0);

        for (size_t i (0); i < d.size (); i += n)
        {
          if (!h && i >= d.size () / 2)
          {
            h = c;
            m = i;
          }

          c.append (string_view (d).substr (i, n));
        }

        r = finish (c, xof);

        if (!h)
          h = digest_context (a);

        h->append (string_view (d).substr (m));

        assert (finish (*h, xof) == r);
        assert (a.xof () || digest (a, d) == r);
      }

      assert (c.finished ());
      c.reset ();
      assert (!c.finished ());

      for (size_t i (0); i != r.size (); ++i)
      {
        print ("{:02x}", static_cast<unsigned char> (r[i]));

        if ((i + 1) % 32 == 0 || i + 1 == r.size ())
          println ();
      }
    }
  }
  catch (const error& e)
  {
    println (cerr, "error: {}", e.what ());
    return 1;
  }
}
