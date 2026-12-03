// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <span>
#include <print>
#include <string>
#include <vector>
#include <cstddef>   // size_t
#include <fstream>
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <algorithm> // min()
#include <string_view>

#include <libopenssl-cxx/tls.hxx>
#include <libopenssl-cxx/pkey.hxx>
#include <libopenssl-cxx/types.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

namespace
{
  // Return the contents of the file.
  //
  string
  read_file (const char* f)
  {
    ifstream s (f, ios_base::binary);
    assert (s);

    return string (istreambuf_iterator<char> (s), {});
  }

  // Return the comma-separated values.
  //
  vector<string_view>
  split (string_view s)
  {
    vector<string_view> r;
    for (size_t p (0);; )
    {
      const size_t e (s.find (',', p));
      r.push_back (s.substr (p, e - p));

      if (e == string_view::npos)
        break;

      p = e + 1;
    }

    return r;
  }

  // One end of the connection.
  //
  struct peer
  {
    const char* name;
    tls_session session;
  };

  // Move the output of one end to the other over the transport, n bytes at
  // a time at most.
  //
  void
  transfer (peer& from, peer& to, size_t n)
  {
    string b (n, '\0');

    while (from.session.output_size () != 0)
      to.session.push_input (
        string_view (b.data (), from.session.pull_output (b)));
  }

  // Print the failure and return false if the operation failed.
  //
  bool
  check (const peer& e, const char* op, const tls_result& r)
  {
    if (r.status != tls_status::failed)
      return true;

    println ("{} {}: {}: {}",
             e.name, op, r.error.category ().name (), r.error.message ());

    return false;
  }
}

// Usage: argv[0] [<options>] <server-chain> <server-key>
//
// Connect a client and a server over a transport in memory, perform the
// handshake, send the data from stdin from the client to the server and
// back, and close the connection with TLS, printing what happens to stdout.
//
// --trust <file>        Trust the certificates on the client.
// --host <host>         Server name for the client, which may be an IP
//                       address.
// --no-verify           Don't verify the server's certificate.
// --client <chain> <key>
//                       Use the client certificate.
// --verify-client <file>
//                       Verify the client's certificate with the trusted
//                       certificates.
// --client-alpn <list>  Comma-separated client ALPN protocols.
// --server-alpn <list>  Comma-separated server ALPN protocols.
// --tls1.3              Accept only TLS 1.3 on the server.
// --chunk <n>           Transfer at most n bytes at a time (16K by default).
// --repeat <n>          Repeat the data n times.
// --truncate            End the transport after the data, without closing
//                       the connection with TLS.
//
int
main (int argc, char* argv[])
{
  tls_context cc (tls_role::client);
  tls_context sc (tls_role::server);

  string host;
  size_t chunk (16384);
  size_t repeat (1);
  bool truncate (false);

  // Keep the ALPN lists' strings alive while their views are in use.
  //
  string calpn, salpn;

  int i (1);
  for (; i != argc && argv[i][0] == '-'; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--no-verify")
      cc.set_verify_peer (false);
    else if (a == "--tls1.3")
      sc.set_min_version (tls_version::tls1_3);
    else if (a == "--truncate")
      truncate = true;
    else
    {
      assert (i + 1 != argc);
      const char* v (argv[++i]);

      if (a == "--trust")
        cc.add_trusted_certificates (read_file (v));
      else if (a == "--host")
        host = v;
      else if (a == "--client")
      {
        assert (i + 1 != argc);
        cc.use_certificate (read_file (v),
                            pkey::load_private (read_file (argv[++i])));
      }
      else if (a == "--verify-client")
      {
        sc.set_verify_peer (true);
        sc.add_trusted_certificates (read_file (v));
      }
      else if (a == "--client-alpn")
        cc.set_alpn_protocols (split (calpn = v));
      else if (a == "--server-alpn")
        sc.set_alpn_protocols (split (salpn = v));
      else if (a == "--chunk")
        chunk = stoul (v);
      else if (a == "--repeat")
        repeat = stoul (v);
      else
        assert (false);
    }
  }

  assert (i + 2 == argc);

  try
  {
    sc.use_certificate (read_file (argv[i]),
                        pkey::load_private (read_file (argv[i + 1])));
  }
  catch (const invalid_data& e)
  {
    println ("server certificate: {}", e.what ());
    return 1;
  }

  peer c {"client", tls_session (cc, host)};
  peer s {"server", tls_session (sc)};

  // Perform the handshake, running each end until it needs input from the
  // other, and stop once one of them fails, after the other end sees its
  // alert.
  //
  {
    bool cd (false), sd (false);

    while (!cd || !sd)
    {
      if (!cd)
      {
        const tls_result r (c.session.handshake ());
        cd = r.status == tls_status::complete;

        if (!check (c, "handshake", r))
        {
          transfer (c, s, chunk);

          if (!sd)
            check (s, "handshake", s.session.handshake ());

          return 1;
        }
      }

      transfer (c, s, chunk);

      if (!sd)
      {
        const tls_result r (s.session.handshake ());
        sd = r.status == tls_status::complete;

        if (!check (s, "handshake", r))
        {
          transfer (s, c, chunk);

          if (!cd)
            check (c, "handshake", c.session.handshake ());

          return 1;
        }
      }

      transfer (s, c, chunk);
    }

    assert (c.session.handshake_complete () &&
            s.session.handshake_complete ());

    assert (c.session.alpn_protocol () == s.session.alpn_protocol ());

    if (const string_view p (c.session.alpn_protocol ()); !p.empty ())
      println ("alpn: {}", p);
  }

  // Send the data to the server, which sends it back.
  //
  string d;
  {
    const string l (istreambuf_iterator<char> (cin), {});

    for (size_t j (0); j != repeat; ++j)
      d += l;
  }

  // Read the data at one end into r until it has n bytes, moving the other
  // end's output as needed. Return false if the read fails.
  //
  auto receive ([chunk] (peer& to, peer& from, size_t n, string& r)
  {
    char b[7]; // Small, to read the records in parts.

    while (r.size () != n)
    {
      transfer (from, to, chunk);

      const tls_result x (to.session.read (span<char> (b)));

      if (!check (to, "read", x))
        return false;

      assert (x.status != tls_status::closed);

      if (x.status == tls_status::complete)
        r.append (b, x.size);
    }

    return true;
  });

  if (!d.empty ())
  {
    tls_result r (c.session.write (d));
    assert (r.status == tls_status::complete && r.size == d.size ());

    string e;
    if (!receive (s, c, d.size (), e))
      return 1;

    assert (e == d);

    r = s.session.write (e);
    assert (r.status == tls_status::complete && r.size == e.size ());

    e.clear ();
    if (!receive (c, s, d.size (), e))
      return 1;

    assert (e == d);

    println ("echo: {} bytes", e.size ());
  }

  // End the transport after the data, which fails the client's read.
  // Otherwise close the connection with TLS, by the client first.
  //
  if (truncate)
  {
    transfer (s, c, chunk);
    c.session.push_end ();

    char b[1];
    const tls_result r (c.session.read (span<char> (b)));

    assert (r.status == tls_status::failed && r.error == tls_truncated ());
    check (c, "read", r);
    return 1;
  }
  else
  {
    tls_result r (c.session.shutdown ());
    assert (r.status == tls_status::want_input);

    transfer (c, s, chunk);

    char b[1];
    r = s.session.read (span<char> (b));
    assert (r.status == tls_status::closed);

    r = s.session.shutdown ();
    assert (r.status == tls_status::complete);

    transfer (s, c, chunk);

    r = c.session.shutdown ();
    assert (r.status == tls_status::complete);

    println ("shutdown: complete");
  }
}
