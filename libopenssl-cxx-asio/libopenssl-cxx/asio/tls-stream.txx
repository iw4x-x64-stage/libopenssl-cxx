// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <span>
#include <utility>     // move()
#include <algorithm>   // min()
#include <string_view>

#include <boost/asio/post.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/write.hpp>
#include <boost/asio/append.hpp>
#include <boost/asio/compose.hpp>

#include <libopenssl-cxx/contract.hxx>

namespace openssl
{
  template <async_stream S>
  tls_stream<S>::
  tls_stream (S next, tls_session s)
    : next_ (std::move (next)),
      session_ (std::move (s)),
      input_ (input_size, '\0'),
      busy_ (false)
  {
  }

  // The asynchronous operation is a state machine, whose state says which
  // I/O it awaits. We run the session operation and write the session's
  // output, if any, to the next layer. Then we complete, unless the session
  // operation wants more input. In that case we read some from the next
  // layer and start over.
  //
  template <async_stream S>
  template <tls_operation O, bool transfer>
  class tls_stream<S>::operation
  {
  public:
    operation (tls_stream& s, O o): stream_ (s), op_ (std::move (o)) {}

    template <std::move_constructible F>
    void
    operator() (F& self, boost::system::error_code e = {}, std::size_t n = 0)
    {
      tls_session& ss (stream_.session_);

      switch (step_)
      {
        case step::start:
        {
          LIBOPENSSL_CXX_PRE (!stream_.busy_);

          stream_.busy_ = true;
          break;
        }
        case step::written:
        {
          if (e)
            return complete (self, e, 0);

          return finish (self);
        }
        case step::received:
        {
          if (e == boost::asio::error::eof)
            ss.push_end ();
          else if (e)
            return complete (self, e, 0);
          else
            ss.push_input (std::string_view (stream_.input_.data (), n));

          break;
        }
        case step::posted:
          return complete (self, e, n);
      }

      // Run the session operation and send its output before anything
      // else, since the peer may be waiting for it.
      //
      result_ = op_ (ss);

      if (const std::size_t m = ss.output_size (); m != 0)
      {
        stream_.output_.resize (m);
        stream_.output_.resize (
          ss.pull_output (std::span<char> (stream_.output_)));

        step_ = step::written;
        io_ = true;

        boost::asio::async_write (stream_.next_,
                                  boost::asio::buffer (stream_.output_),
                                  std::move (self));
        return;
      }

      finish (self);
    }

  private:
    // Complete with the result of the session operation, unless it wants
    // more input, which we then read from the next layer.
    //
    template <std::move_constructible F>
    void
    finish (F& self)
    {
      switch (result_.status)
      {
        case tls_status::complete:
          return complete (self, {}, result_.size);

        case tls_status::want_input:
        {
          step_ = step::received;
          io_ = true;

          stream_.next_.async_read_some (boost::asio::buffer (stream_.input_),
                                         std::move (self));
          return;
        }
        case tls_status::closed:
          return complete (self, boost::asio::error::eof, 0);

        case tls_status::failed:
          return complete (self, boost::system::error_code (result_.error), 0);
      }
    }

    // Call the handler, through its executor if we did no I/O, so that it
    // never runs inside the function that started the operation.
    //
    template <std::move_constructible F>
    void
    complete (F& self, boost::system::error_code e, std::size_t n)
    {
      if (!io_)
      {
        step_ = step::posted;
        io_ = true;

        boost::asio::post (boost::asio::append (std::move (self), e, n));
        return;
      }

      stream_.busy_ = false;

      if constexpr (transfer)
        self.complete (e, n);
      else
        self.complete (e);
    }

  private:
    enum class step
    {
      start,    // Started, awaiting nothing.
      written,  // The session's output is written to the next layer.
      received, // The peer's data is read from the next layer.
      posted    // The handler is called through its executor.
    };

    tls_stream& stream_;
    O           op_;
    step        step_ = step::start;
    tls_result  result_ {};
    bool        io_ = false; // The operation did some I/O.
  };

  template <async_stream S>
  template <boost::asio::completion_token_for<tls_signature> T>
  auto tls_stream<S>::
  async_handshake (T&& t)
  {
    auto o ([] (tls_session& s) {return s.handshake ();});

    return boost::asio::async_compose<T, tls_signature> (
      operation<decltype (o), false> (*this, o), t, next_);
  }

  template <async_stream S>
  template <mutable_buffers B,
            boost::asio::completion_token_for<tls_transfer_signature> T>
  auto tls_stream<S>::
  async_read_some (const B& b, T&& t)
  {
    // As other Boost.Asio streams, read into the first buffer that is not
    // empty.
    //
    boost::asio::mutable_buffer m;
    for (auto i (boost::asio::buffer_sequence_begin (b));
         i != boost::asio::buffer_sequence_end (b);
         ++i)
    {
      if (boost::asio::mutable_buffer x (*i); x.size () != 0)
      {
        m = x;
        break;
      }
    }

    auto o ([m] (tls_session& s)
    {
      return m.size () != 0
        ? s.read (std::span<char> (static_cast<char*> (m.data ()), m.size ()))
        : tls_result {tls_status::complete, 0, std::error_code ()};
    });

    return boost::asio::async_compose<T, tls_transfer_signature> (
      operation<decltype (o), true> (*this, o), t, next_);
  }

  template <async_stream S>
  template <const_buffers B,
            boost::asio::completion_token_for<tls_transfer_signature> T>
  auto tls_stream<S>::
  async_write_some (const B& b, T&& t)
  {
    // As above, but write from the first buffer that is not empty, up to
    // max_write bytes.
    //
    boost::asio::const_buffer c;
    for (auto i (boost::asio::buffer_sequence_begin (b));
         i != boost::asio::buffer_sequence_end (b);
         ++i)
    {
      if (boost::asio::const_buffer x (*i); x.size () != 0)
      {
        c = x;
        break;
      }
    }

    auto o ([c] (tls_session& s)
    {
      return c.size () != 0
        ? s.write (std::string_view (static_cast<const char*> (c.data ()),
                                     std::min (c.size (), max_write)))
        : tls_result {tls_status::complete, 0, std::error_code ()};
    });

    return boost::asio::async_compose<T, tls_transfer_signature> (
      operation<decltype (o), true> (*this, o), t, next_);
  }

  template <async_stream S>
  template <boost::asio::completion_token_for<tls_signature> T>
  auto tls_stream<S>::
  async_shutdown (T&& t)
  {
    auto o ([] (tls_session& s) {return s.shutdown ();});

    return boost::asio::async_compose<T, tls_signature> (
      operation<decltype (o), false> (*this, o), t, next_);
  }
}
