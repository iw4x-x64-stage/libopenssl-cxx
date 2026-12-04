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
      reading_ (false),
      writing_ (false),
      receiving_ (false),
      sending_ (false)
  {
  }

  template <async_stream S>
  void tls_stream<S>::
  resume (boost::system::error_code e)
  {
    if (waiter_)
    {
      // Clear the waiter before calling it, since the call moves the
      // operation's handler out and leaves the function spent.
      //
      auto w (std::move (waiter_));
      waiter_ = nullptr;
      w (e);
    }
  }

  // The asynchronous operation is a state machine, whose state says what it
  // awaits. We run the session operation and write the session's output, if
  // any, to the next layer. Then we complete, unless the session operation
  // wants more input. In that case we read some from the next layer and
  // start over.
  //
  // Since a read and a write may be outstanding at the same time, each
  // direction of the next layer is used by one operation at a time
  // (receiving_ and sending_). An operation that finds its direction busy
  // registers as the stream's waiter and is resumed when the other
  // operation's I/O completes. It then looks at the session again, since
  // that I/O may have done the job for it: a write may have sent our output
  // together with the other operation's, and a read may have received the
  // input that we need.
  //
  template <async_stream S>
  template <tls_operation O, bool transfer>
  class tls_stream<S>::operation
  {
  private:
    enum class step
    {
      start,    // Started, awaiting nothing.
      written,  // Awaiting the write of the session's output.
      received, // Awaiting the read of the peer's data.
      resumed,  // Awaiting the other operation's I/O.
      posted    // Awaiting the posted completion.
    };

    // The other operation's I/O that we await.
    //
    enum class wait
    {
      output, // The next layer's write.
      input   // The next layer's read.
    };

  public:
    operation (tls_stream& s, direction d, O o)
      : stream_ (s), direction_ (d), op_ (std::move (o)) {}

    template <std::move_constructible F>
    void
    operator() (F& self, boost::system::error_code e = {}, std::size_t n = 0)
    {
      tls_session& ss (stream_.session_);

      switch (step_)
      {
        case step::start:
        {
          switch (direction_)
          {
            case direction::in:
            {
              LIBOPENSSL_CXX_PRE (!stream_.reading_);
              stream_.reading_ = true;
              break;
            }
            case direction::out:
            {
              LIBOPENSSL_CXX_PRE (!stream_.writing_);
              stream_.writing_ = true;
              break;
            }
            case direction::both:
            {
              LIBOPENSSL_CXX_PRE (!stream_.reading_ && !stream_.writing_);
              stream_.reading_ = true;
              stream_.writing_ = true;
              break;
            }
          }

          break;
        }
        case step::written:
        {
          stream_.sending_ = false;
          stream_.resume (e);

          if (e)
            return complete (self, e, 0);

          return finish (self);
        }
        case step::received:
        {
          stream_.receiving_ = false;

          if (e == boost::asio::error::eof)
            ss.push_end ();
          else if (!e)
            ss.push_input (std::string_view (stream_.input_.data (), n));

          stream_.resume (e == boost::asio::error::eof
                          ? boost::system::error_code ()
                          : e);

          if (e && e != boost::asio::error::eof)
            return complete (self, e, 0);

          break;
        }
        case step::resumed:
        {
          if (e)
            return complete (self, e, 0);

          // If we waited to write, then we send whatever output the
          // session still has, which is nothing if the other operation's
          // write took ours as well. If we waited for input, then the
          // session has what the other operation read, and we run our
          // session operation again.
          //
          if (waited_ == wait::output)
            return send (self);

          break;
        }
        case step::posted:
          return complete (self, e, n);
      }

      result_ = op_ (ss);
      send (self);
    }

  private:
    // Send the session's output before anything else, since the peer may be
    // waiting for it. Then finish.
    //
    template <std::move_constructible F>
    void
    send (F& self)
    {
      tls_session& ss (stream_.session_);

      if (const std::size_t m = ss.output_size (); m != 0)
      {
        if (stream_.sending_)
          return await (self, wait::output);

        stream_.output_.resize (m);
        stream_.output_.resize (
          ss.pull_output (std::span<char> (stream_.output_)));

        step_ = step::written;
        io_ = true;
        stream_.sending_ = true;

        boost::asio::async_write (stream_.next_,
                                  boost::asio::buffer (stream_.output_),
                                  std::move (self));
        return;
      }

      finish (self);
    }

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
          if (stream_.receiving_)
            return await (self, wait::input);

          step_ = step::received;
          io_ = true;
          stream_.receiving_ = true;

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

    // Register as the stream's waiter until the other operation's I/O
    // completes. Note that we are resumed with a post to the stream's
    // executor (see complete() for why not the handler's), which is how an
    // I/O completion arrives as well, and never inside the other operation.
    //
    template <std::move_constructible F>
    void
    await (F& self, wait w)
    {
      LIBOPENSSL_CXX_ASSERT (!stream_.waiter_);

      step_ = step::resumed;
      waited_ = w;
      io_ = true;

      auto r ([&t = stream_, s = std::move (self)]
              (boost::system::error_code e) mutable
      {
        boost::asio::post (t.get_executor (),
                           boost::asio::append (std::move (s), e, 0));
      });

      stream_.waiter_ = std::move (r);
    }

    // Call the handler, through its executor if we did no I/O, so that it
    // never runs inside the function that started the operation.
    //
    // Note that we post to the stream's executor, which then dispatches to
    // the handler's. Posting to the handler's directly would require it not
    // to block, which, for example, any_completion_handler's executor
    // doesn't support.
    //
    // If we fail, we also resume the waiter with our error. Normally there
    // is none at this point, since we resume the waiter as soon as our I/O
    // completes, but this way nobody is left waiting on I/O that will never
    // happen.
    //
    template <std::move_constructible F>
    void
    complete (F& self, boost::system::error_code e, std::size_t n)
    {
      if (!io_)
      {
        step_ = step::posted;
        io_ = true;

        boost::asio::post (stream_.get_executor (),
                           boost::asio::append (std::move (self), e, n));
        return;
      }

      if (e)
        stream_.resume (e);

      switch (direction_)
      {
        case direction::in:   stream_.reading_ = false; break;
        case direction::out:  stream_.writing_ = false; break;
        case direction::both: stream_.reading_ = stream_.writing_ = false;
      }

      if constexpr (transfer)
        self.complete (e, n);
      else
        self.complete (e);
    }

  private:
    tls_stream& stream_;
    direction   direction_;
    O           op_;
    step        step_ = step::start;
    wait        waited_ = wait::output;
    tls_result  result_ {};
    bool        io_ = false; // We left the initiating function.
  };

  template <async_stream S>
  template <boost::asio::completion_token_for<tls_signature> T>
  auto tls_stream<S>::
  async_handshake (T&& t)
  {
    auto o ([] (tls_session& s) {return s.handshake ();});

    return boost::asio::async_compose<T, tls_signature> (
      operation<decltype (o), false> (*this, direction::both, o), t, next_);
  }

  template <async_stream S>
  template <mutable_buffers B,
            boost::asio::completion_token_for<tls_transfer_signature> T>
  auto tls_stream<S>::
  async_read_some (const B& b, T&& t)
  {
    // As other Boost.Asio streams do, read into the first buffer that is not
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
      operation<decltype (o), true> (*this, direction::in, o), t, next_);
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
      operation<decltype (o), true> (*this, direction::out, o), t, next_);
  }

  template <async_stream S>
  template <boost::asio::completion_token_for<tls_signature> T>
  auto tls_stream<S>::
  async_shutdown (T&& t)
  {
    auto o ([] (tls_session& s) {return s.shutdown ();});

    return boost::asio::async_compose<T, tls_signature> (
      operation<decltype (o), false> (*this, direction::both, o), t, next_);
  }
}
