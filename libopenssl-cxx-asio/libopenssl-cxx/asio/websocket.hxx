// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <utility> // forward()

#include <boost/asio/async_result.hpp>

#include <boost/beast/core/role.hpp>

#include <libopenssl-cxx/asio/tls-stream.hxx>

// Beast's WebSocket over the TLS stream.
//
namespace openssl
{
  // Close the connection under a WebSocket stream once its closing
  // handshake is complete. Beast's websocket::stream calls async_teardown()
  // on its next layer and finds this overload with the argument-dependent
  // lookup, which is what lets it run over tls_stream. For example:
  //
  // beast::websocket::stream<tls_stream<beast::tcp_stream>> ws (
  //   beast::tcp_stream (move (sock)),
  //   tls_session (ctx, host));
  //
  // We only close the connection with TLS here, and the socket underneath
  // stays open until the stream is destroyed. Beast's teardown for
  // ssl_stream, on the other hand, also tears down the socket once the TLS
  // shutdown completes.
  //
  // @@ Should we do the same? Then the socket would close as soon as the
  //    WebSocket stream is done with it.
  //
  // Note that there is no synchronous counterpart since the stream has no
  // synchronous operations, and so only the WebSocket stream's asynchronous
  // operations work over it.
  //
  template <async_stream S,
            boost::asio::completion_token_for<tls_signature> T>
  auto
  async_teardown (boost::beast::role_type, tls_stream<S>& s, T&& t)
  {
    return s.async_shutdown (std::forward<T> (t));
  }
}
