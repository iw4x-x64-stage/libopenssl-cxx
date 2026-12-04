// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <ios>       // ios_base
#include <print>
#include <string>
#include <cstddef>   // size_t
#include <fstream>
#include <utility>   // move()
#include <iostream>
#include <iterator>  // istreambuf_iterator
#include <exception> // exception_ptr, rethrow_exception()
#include <string_view>

#include <boost/asio/read.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/any_completion_handler.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>

#include <libopenssl-cxx/tls.hxx>
#include <libopenssl-cxx/pkey.hxx>

#include <libopenssl-cxx/asio/tls-stream.hxx>
#include <libopenssl-cxx/asio/websocket.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

namespace asio = boost::asio;

using asio::ip::tcp;
using namespace asio::experimental::awaitable_operators;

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

  // Print the error and return true if there is one.
  //
  bool
  failed (const char* what, const boost::system::error_code& e)
  {
    if (!e)
      return false;

    println ("{}: {}", what, e.message ());
    return true;
  }

  using token = asio::as_tuple_t<asio::use_awaitable_t<>>;
  constexpr token use_tuple;

  // Accept the connection and echo the data back until the client closes
  // the connection, which we then close as well. If stream is true, then
  // echo whatever each read returns right away, otherwise read all the data
  // first. If truncate is true, then close the socket after echoing the
  // data, without closing the connection with TLS.
  //
  asio::awaitable<void>
  serve (tcp::acceptor& a,
         const tls_context& c,
         size_t n,
         bool stream,
         bool truncate)
  {
    tls_stream<tcp::socket> s (co_await a.async_accept (asio::use_awaitable),
                               tls_session (c));

    if (auto [e] = co_await s.async_handshake (use_tuple);
        failed ("server handshake", e))
      co_return;

    if (stream)
    {
      string d (16384, '\0');

      for (size_t m (0); m != n; )
      {
        auto [e, k] = co_await s.async_read_some (asio::buffer (d), use_tuple);

        if (failed ("server read", e))
          co_return;

        if (auto [e, _] = co_await asio::async_write (s,
                                                      asio::buffer (d, k),
                                                      use_tuple);
            failed ("server write", e))
          co_return;

        m += k;
      }
    }
    else if (n != 0)
    {
      string d (n, '\0');

      if (auto [e, m] = co_await asio::async_read (s,
                                                   asio::buffer (d),
                                                   use_tuple);
          failed ("server read", e))
        co_return;

      if (auto [e, m] = co_await asio::async_write (s,
                                                    asio::buffer (d),
                                                    use_tuple);
          failed ("server write", e))
        co_return;
    }

    if (truncate)
    {
      s.next_layer ().close ();
      co_return;
    }

    // Wait for the client to close the connection, which is the end of the
    // data for a read.
    //
    {
      char b[1];
      auto [e, m] = co_await s.async_read_some (asio::buffer (b), use_tuple);
      assert (e == asio::error::eof && m == 0);
    }

    if (auto [e] = co_await s.async_shutdown (use_tuple);
        failed ("server shutdown", e))
      co_return;
  }

  // Send the data to the server over a new connection and read it back.
  // Then close the connection. If duplex is true, then read the data back
  // while it is still being sent, and close the connection with
  // async_teardown().
  //
  asio::awaitable<void>
  connect (tcp::endpoint p,
           const tls_context& c,
           string host,
           string d,
           bool duplex,
           bool truncate)
  {
    tcp::socket sock (co_await asio::this_coro::executor);
    co_await sock.async_connect (p, asio::use_awaitable);

    tls_stream<tcp::socket> s (move (sock), tls_session (c, host));

    if (auto [e] = co_await s.async_handshake (use_tuple);
        failed ("client handshake", e))
      co_return;

    // Make sure that a read and a write of empty buffers complete with zero
    // bytes, without waiting for the server.
    //
    {
      auto [e, m] = co_await s.async_read_some (asio::mutable_buffer (),
                                                use_tuple);
      assert (!e && m == 0);
    }

    {
      auto [e, m] = co_await s.async_write_some (asio::const_buffer (),
                                                 use_tuple);
      assert (!e && m == 0);
    }

    // As above but through a type-erased handler, which, unlike the
    // coroutine's, has an executor that can't be required not to block.
    //
    {
      auto [e, m] = co_await asio::async_initiate<const token&,
                                                  tls_transfer_signature> (
        [&s] (asio::any_completion_handler<tls_transfer_signature> h)
        {
          s.async_read_some (asio::mutable_buffer (), move (h));
        },
        use_tuple);

      assert (!e && m == 0);
    }

    if (duplex)
    {
      string r (d.size (), '\0');

      auto send ([&s, &d] () -> asio::awaitable<void>
      {
        auto [e, m] = co_await asio::async_write (s,
                                                  asio::buffer (d),
                                                  use_tuple);
        failed ("client write", e);
      });

      auto receive ([&s, &r] () -> asio::awaitable<void>
      {
        auto [e, m] = co_await asio::async_read (s,
                                                 asio::buffer (r),
                                                 use_tuple);
        failed ("client read", e);
      });

      co_await (send () && receive ());

      assert (r == d);
      println ("echo: {} bytes", r.size ());

      if (auto [e] = co_await async_teardown (boost::beast::role_type::client,
                                              s,
                                              use_tuple);
          failed ("client teardown", e))
        co_return;

      println ("teardown: complete");
      co_return;
    }

    if (!d.empty ())
    {
      if (auto [e, m] = co_await asio::async_write (s,
                                                    asio::buffer (d),
                                                    use_tuple);
          failed ("client write", e))
        co_return;

      string r (d.size (), '\0');

      if (auto [e, m] = co_await asio::async_read (s,
                                                   asio::buffer (r),
                                                   use_tuple);
          failed ("client read", e))
        co_return;

      assert (r == d);
      println ("echo: {} bytes", r.size ());
    }

    if (truncate)
    {
      char b[1];
      auto [e, m] = co_await s.async_read_some (asio::buffer (b), use_tuple);

      assert (e == tls_truncated ());
      failed ("client read", e);
      co_return;
    }

    if (auto [e] = co_await s.async_shutdown (use_tuple);
        failed ("client shutdown", e))
      co_return;

    println ("shutdown: complete");
  }
}

// Usage: argv[0] [<options>] <ca> <server-chain> <server-key>
//
// Connect a client and a server over a TCP connection on the loopback
// interface, perform the handshake, send the data from stdin from the
// client to the server and back, and close the connection with TLS,
// printing what happens to stdout. The client trusts the CA.
//
// --host <host>  Server name for the client (localhost by default).
// --repeat <n>   Repeat the data n times.
// --duplex       Read the data back on the client while it is still being
//                sent, with the server echoing each part as it arrives.
// --truncate     Close the server's socket after the data, without closing
//                the connection with TLS.
//
int
main (int argc, char* argv[])
{
  string host ("localhost");
  size_t repeat (1);
  bool duplex (false);
  bool truncate (false);

  int i (1);
  for (; i != argc && argv[i][0] == '-'; ++i)
  {
    const string_view a (argv[i]);

    if (a == "--duplex")
      duplex = true;
    else if (a == "--truncate")
      truncate = true;
    else
    {
      assert (i + 1 != argc);
      const char* v (argv[++i]);

      if (a == "--host")
        host = v;
      else if (a == "--repeat")
        repeat = stoul (v);
      else
        assert (false);
    }
  }

  assert (i + 3 == argc);

  tls_context cc (tls_role::client);
  cc.add_trusted_certificates (read_file (argv[i]));

  tls_context sc (tls_role::server);
  sc.use_certificate (read_file (argv[i + 1]),
                      pkey::load_private (read_file (argv[i + 2])));

  string d;
  {
    const string l (istreambuf_iterator<char> (cin), {});

    for (size_t j (0); j != repeat; ++j)
      d += l;
  }

  asio::io_context ioc;

  tcp::acceptor a (ioc, tcp::endpoint (asio::ip::address_v4::loopback (), 0));

  auto rethrow ([] (exception_ptr e)
  {
    if (e)
      rethrow_exception (e);
  });

  asio::co_spawn (ioc, serve (a, sc, d.size (), duplex, truncate), rethrow);

  asio::co_spawn (ioc,
                  connect (a.local_endpoint (), cc, host, d, duplex, truncate),
                  rethrow);

  ioc.run ();
}
