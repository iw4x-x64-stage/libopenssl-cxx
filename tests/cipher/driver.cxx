// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <span>
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <cstdio>    // stdin
#include <sstream>
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <optional>
#include <stdexcept> // invalid_argument
#include <algorithm> // ranges::all_of(), max()
#include <string_view>

#ifdef _WIN32
#  include <io.h>    // _setmode(), _fileno()
#  include <fcntl.h> // _O_BINARY
#endif

#include <libopenssl-cxx/types.hxx>
#include <libopenssl-cxx/cipher.hxx>
#include <libopenssl-cxx/digest.hxx>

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

  // Run the data through the context, n bytes at a time, and return the
  // output.
  //
  string
  transform (cipher_context& c, string_view aad, string_view d, size_t n)
  {
    for (size_t i (0); i < aad.size (); i += n)
      c.update_aad (aad.substr (i, n));

    string r;
    string b (c.update_bound (n), '\0');

    for (size_t i (0); i < d.size (); i += n)
    {
      const string_view p (d.substr (i, n));
      const span<char> o (span<char> (b).first (c.update_bound (p.size ())));

      r.append (b, 0, c.update (p, o));
    }

    b.resize (max (b.size (), c.algorithm ().block_size ()));
    r.append (b, 0, c.finish (b));

    return r;
  }

  // As above but transform the data in place, n bytes at a time, which
  // must be a whole number of blocks unless it is all the data.
  //
  string
  transform_in_place (cipher_context& c,
                      string_view aad,
                      string d,
                      size_t n)
  {
    for (size_t i (0); i < aad.size (); i += n)
      c.update_aad (aad.substr (i, n));

    size_t r (0);
    for (size_t i (0); i < d.size (); i += n)
    {
      const span<char> p (span<char> (d).subspan (i, min (n, d.size () - i)));
      const size_t m (c.update_in_place (p));

      // The output of each part but the last is where its input was.
      //
      assert (m == p.size () || i + p.size () == d.size ());
      r += m;
    }

    d.resize (max (d.size (), r + c.finish_bound ()));
    r += c.finish (span<char> (d).subspan (r));

    assert (c.finish_bound () == 0);

    d.resize (r);
    return d;
  }
}

// Usage: argv[0] [<options>] <algorithm> <key> <iv>
//
// Encrypt the data that stdin has in hex with the algorithm and with the key
// and IV given in hex, and print the result in hex, 32 bytes per line. For
// an authenticated mode, print the tag on the next line. Also check that the
// result decrypts back into the data, that the context gives the same
// result again after a reset, and that so do the whole-data functions.
//
// --decrypt
//
//   Decrypt the data. For an authenticated mode the tag must be given with
//   --tag.
//
// --no-padding
//
//   Don't pad the data of a block mode.
//
// --aad <hex>
//
//   Authenticate the associated data.
//
// --tag <hex>
//
//   Verify the tag when decrypting.
//
// --tag-size <n>
//
//   Produce an n-byte tag when encrypting (16 by default).
//
// --chunk <n>
//
//   Pass the associated data and the data n bytes at a time (all at once by
//   default).
//
// --raw
//
//   Read the data from stdin as is (in hex by default).
//
// --digest
//
//   Print the SHA2-256 digest of the result in its place.
//
// --info
//
//   Print the algorithm's name and sizes, and whether it is an authenticated
//   mode, in place of the result.
//
int
main (int argc, char* argv[])
{
  bool dec (false);
  cipher_padding pad (cipher_padding::pkcs7);
  string aad;
  optional<string> tag;
  size_t tag_size (16);
  optional<size_t> chunk;
  bool raw (false);
  bool dig (false);
  bool info (false);

  int i (1);
  for (; i != argc && argv[i][0] == '-'; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--decrypt")
      dec = true;
    else if (a == "--no-padding")
      pad = cipher_padding::none;
    else if (a == "--raw")
      raw = true;
    else if (a == "--digest")
      dig = true;
    else if (a == "--info")
      info = true;
    else
    {
      assert (i + 1 != argc);
      const string_view v (argv[++i]);

      if (a == "--aad")
        aad = unhex (v);
      else if (a == "--tag")
        tag = unhex (v);
      else if (a == "--tag-size")
        tag_size = stoul (string (v));
      else if (a == "--chunk")
        chunk = stoul (string (v));
      else
        assert (false);
    }
  }

  // Switch stdin to binary mode since on Windows the text mode would drop
  // the CR from each CRLF in the raw data.
  //
#ifdef _WIN32
  _setmode (_fileno (stdin), _O_BINARY);
#endif

  cin.exceptions (ios_base::badbit);

  try
  {
    assert (i != argc);
    const cipher_algorithm a (argv[i++]);

    if (info)
      println ("{} {} {} {} {}",
               a.name (),
               a.key_size (),
               a.iv_size (),
               a.block_size (),
               a.aead ());
    else
    {
      assert (i + 2 == argc);

      const string key (unhex (argv[i]));
      const string iv (unhex (argv[i + 1]));

      string d;

      if (raw)
        d.assign (istreambuf_iterator<char> (cin), {});
      else
      {
        for (string l; getline (cin, l); )
          d += unhex (l);
      }

      const size_t n (chunk
                      ? *chunk
                      : max<size_t> (d.size () + aad.size (), 1));

      const cipher_direction o (dec
                                ? cipher_direction::decrypt
                                : cipher_direction::encrypt);

      // Open the data in place first, so that we can see what is left of it
      // if the tag doesn't match.
      //
      string opened;

      if (dec && tag)
      {
        opened = d + *tag;

        try
        {
          opened.resize (
            open_in_place (a, key, iv, aad, opened, tag->size ()));
        }
        catch (const invalid_data& e)
        {
          assert (opened.find_first_not_of ('\0') >= d.size ());

          println (cerr, "error: {}", e.what ());
          return 1;
        }
      }

      cipher_context c (a, o, key, iv, pad);

      if (dec && tag)
        c.set_tag (*tag);

      const string r (transform (c, aad, d, n));
      const string t (a.aead () && !dec ? c.tag (tag_size) : string ());

      // Run the same data through the context again after a reset.
      //
      c.reset (iv);

      if (dec && tag)
        c.set_tag (*tag);

      assert (transform (c, aad, d, n) == r);
      assert (t.empty () || c.tag (tag_size) == t);

      // And once more in place, which needs the parts before the last to be
      // whole blocks and, when decrypting with padding, the data in a single
      // part.
      //
      {
        const bool held (dec                          &&
                         pad == cipher_padding::pkcs7 &&
                         !a.aead ()                   &&
                         a.block_size () > 1);

        if (n >= d.size () || (n % a.block_size () == 0 && !held))
        {
          c.reset (iv);

          if (dec && tag)
            c.set_tag (*tag);

          assert (transform_in_place (c, aad, d, n) == r);
          assert (t.empty () || c.tag (tag_size) == t);
        }
      }

      // Turn the result back into the data, with a context and with the
      // whole-data functions.
      //
      if (a.aead ())
      {
        const cipher_direction b (dec
                                  ? cipher_direction::encrypt
                                  : cipher_direction::decrypt);

        cipher_context x (a, b, key, iv);

        if (!dec)
          x.set_tag (t);

        assert (transform (x, aad, r, n) == d);
        assert (!dec || x.tag (tag->size ()) == *tag);

        if (dec)
        {
          assert (open (a, key, iv, aad, d + *tag, tag->size ()) == r);
          assert (opened == r);
        }
        else
        {
          assert (seal (a, key, iv, aad, d, tag_size) == r + t);

          string s (d + string (tag_size, '\0'));
          s.resize (seal_in_place (a, key, iv, aad, s, d.size (), tag_size));
          assert (s == r + t);
        }
      }
      else
      {
        const cipher_direction b (dec
                                  ? cipher_direction::encrypt
                                  : cipher_direction::decrypt);

        cipher_context x (a, b, key, iv, pad);

        assert (transform (x, aad, r, n) == d);

        if (dec)
        {
          assert (decrypt (a, key, iv, d, pad) == r);

          string s (d);
          s.resize (decrypt_in_place (a, key, iv, s, pad));
          assert (s == r);
        }
        else
        {
          assert (encrypt (a, key, iv, d, pad) == r);
          assert (encrypted_size (a, d.size (), pad) == r.size ());

          string s (d);
          s.resize (encrypted_size (a, d.size (), pad));
          s.resize (encrypt_in_place (a, key, iv, s, d.size (), pad));
          assert (s == r);
        }
      }

      if (dig)
        print_hex (digest ("SHA2-256", r));
      else
      {
        print_hex (r);

        if (!t.empty ())
          print_hex (t);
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
