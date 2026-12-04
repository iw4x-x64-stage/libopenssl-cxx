// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <string>
#include <cstddef>     // size_t
#include <concepts>    // convertible_to, invocable, same_as
#include <functional>  // move_only_function
#include <type_traits> // invoke_result_t

#include <boost/asio/buffer.hpp>
#include <boost/asio/deferred.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/default_completion_token.hpp>

#include <boost/system/error_code.hpp>

#include <libopenssl-cxx/tls.hxx>

// TLS over Boost.Asio streams.
//
namespace openssl
{
  // Boost.Asio stream with asynchronous reads and writes, such as a TCP
  // socket. Beast's tcp_stream is one as well.
  //
  template <typename S>
  concept async_stream =
    requires (S& s, boost::asio::mutable_buffer m, boost::asio::const_buffer c)
  {
    typename S::executor_type;

    {s.get_executor ()} -> std::convertible_to<typename S::executor_type>;

    s.async_read_some (m, boost::asio::deferred);
    s.async_write_some (c, boost::asio::deferred);
  };

  // Boost.Asio buffer sequences that a read fills and that a write takes.
  //
  template <typename B>
  concept mutable_buffers = boost::asio::is_mutable_buffer_sequence<B>::value;

  template <typename B>
  concept const_buffers = boost::asio::is_const_buffer_sequence<B>::value;

  // Session operation, such as tls_session::read(), that returns its
  // result.
  //
  template <typename O>
  concept tls_operation =
    std::invocable<O&, tls_session&> &&
    std::same_as<std::invoke_result_t<O&, tls_session&>, tls_result>;

  // Completion signatures of the stream's operations, with the number of
  // bytes transferred for the reads and the writes.
  //
  using tls_signature          = void (boost::system::error_code);
  using tls_transfer_signature = void (boost::system::error_code,
                                       std::size_t);

  // Stream that runs a TLS session over another stream, the next layer.
  // Since it is a Boost.Asio stream as well, it works with Beast's HTTP and
  // with boost::asio::async_read(), for instance:
  //
  // tls_stream<tcp::socket> s (move (sock), tls_session (ctx, host));
  //
  // co_await s.async_handshake (use_awaitable);
  // co_await async_write (s, buffer (request), use_awaitable);
  // ...
  // co_await s.async_shutdown (use_awaitable);
  //
  // Each operation runs the matching session operation (see tls_session for
  // details) until it completes, sending the session's output to the next
  // layer and reading the peer's data from it as the session needs. Note
  // that the handler is never called from inside the function that starts
  // the operation, the same as with Boost.Asio's sockets, even when the
  // operation completes right away (a read, for example, may find its data
  // already in the session).
  //
  // The stream allows what a socket allows: a read and a write may be
  // outstanding at the same time, which full-duplex protocols such as
  // WebSocket rely on, since their peer may send at any time. The handshake
  // and the shutdown, however, must each be the only outstanding operation.
  //
  // Note that a read and a write running at the same time still share the
  // session and the next layer, and a read may need to send as well (to
  // refuse the peer's renegotiation with an alert, for example), just as a
  // write may need the peer's data. So we let one operation at a time read
  // from the next layer, and one at a time write to it. An operation that
  // finds the next layer busy waits until the other operation's I/O
  // completes and then looks at the session again, which by then may have
  // what the operation was after.
  //
  // An operation completes with the next layer's error if the next layer
  // fails, and with the session's error if the connection fails (see
  // tls_session for details, the error categories included). A read
  // completes with boost::asio::error::eof once the peer closes the
  // connection with TLS, which is what Beast expects at the end of the
  // data. Note that if the next layer's data ends first, the connection
  // fails, since someone may have cut the data short (see tls_truncated()
  // for details).
  //
  // After a failed operation, including a canceled one, the stream can only
  // be destroyed. An operation that waits for the failed operation's I/O
  // completes with the same error, while one that is doing I/O goes on
  // until that I/O completes. In any case, the stream must stay alive and
  // in place until its outstanding operations complete.
  //
  template <async_stream S>
  class tls_stream
  {
  public:
    using next_layer_type = S;
    using executor_type   = typename S::executor_type;

    // Take over the next layer, which is connected to the peer, and the
    // session to run over it.
    //
    tls_stream (S next, tls_session);

    executor_type
    get_executor () {return next_.get_executor ();}

    S&
    next_layer () noexcept {return next_;}

    const S&
    next_layer () const noexcept {return next_;}

    tls_session&
    session () noexcept {return session_;}

    const tls_session&
    session () const noexcept {return session_;}

    // Perform the handshake.
    //
    template <boost::asio::completion_token_for<tls_signature> T =
                boost::asio::default_completion_token_t<executor_type>>
    auto
    async_handshake (T&& = T ());

    // Read some of the peer's data into the first non-empty buffer and
    // complete with the number of bytes read. Complete with zero bytes,
    // without any I/O, if all of the buffers are empty.
    //
    template <mutable_buffers B,
              boost::asio::completion_token_for<tls_transfer_signature> T =
                boost::asio::default_completion_token_t<executor_type>>
    auto
    async_read_some (const B&, T&& = T ());

    // Write up to 64KiB of the data in the first non-empty buffer and
    // complete with the number of bytes written once their records are
    // written to the next layer. Complete with zero bytes, without any I/O,
    // if all of the buffers are empty.
    //
    template <const_buffers B,
              boost::asio::completion_token_for<tls_transfer_signature> T =
                boost::asio::default_completion_token_t<executor_type>>
    auto
    async_write_some (const B&, T&& = T ());

    // Close the connection with TLS and complete once the peer does the same
    // (see tls_session::shutdown() for details).
    //
    template <boost::asio::completion_token_for<tls_signature> T =
                boost::asio::default_completion_token_t<executor_type>>
    auto
    async_shutdown (T&& = T ());

  private:
    // An operation's direction says which of the reading_ and writing_
    // flags it holds while it is outstanding (see above).
    //
    enum class direction
    {
      in,   // Read.
      out,  // Write.
      both  // Handshake, shutdown.
    };

    // Asynchronous operation that runs the session operation until it
    // completes, completing with the number of bytes transferred if
    // transfer is true.
    //
    template <tls_operation O, bool transfer>
    class operation;

    // Resume the waiting operation, if any, with the error.
    //
    void
    resume (boost::system::error_code);

    // Largest part of the data that a write takes, which bounds the output
    // that the session keeps for one write.
    //
    static constexpr std::size_t max_write = 65536;

    // Size of the buffer for the next layer's reads. A TLS record holds at
    // most 16KiB of data plus some overhead, so the largest records take two
    // reads.
    //
    static constexpr std::size_t input_size = 16384;

    S           next_;
    tls_session session_;
    std::string input_;     // The peer's data read from the next layer.
    std::string output_;    // The session's data to write to the next layer.
    bool        reading_;   // An outstanding operation reads (see direction).
    bool        writing_;   // An outstanding operation writes (see direction).
    bool        receiving_; // The next layer's read is outstanding.
    bool        sending_;   // The next layer's write is outstanding.

    // Operation that waits for the other one's I/O to complete. It is
    // resumed with the I/O's error, if any.
    //
    // Note that there is at most one since the operation that it waits for
    // is doing I/O and so is not waiting itself.
    //
    std::move_only_function<void (boost::system::error_code)> waiter_;
  };
}

#include <libopenssl-cxx/asio/tls-stream.txx>
