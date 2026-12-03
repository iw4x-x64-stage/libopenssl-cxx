// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <format>
#include <utility>      // forward()
#include <concepts>     // derived_from
#include <exception>    // exception
#include <stdexcept>    // logic_error, invalid_argument, runtime_error, etc
#include <system_error> // system_error, error_code, error_category

#include <libopenssl-cxx/export.hxx>

// OpenSSL interface types.
//
// We tell three kinds of failures apart by who is to blame. A call that
// breaks a function's contract, such as passing a key of the wrong size, is
// a bug in the caller and a contract violation (see contract.hxx). Data
// that comes from outside the program and turns out to be invalid, such as
// a ciphertext that fails authentication, is reported with invalid_data.
// And everything else that OpenSSL reports, such as an algorithm missing
// from the loaded providers, is reported with error, which carries the code
// that OpenSSL recorded. The exception is running out of memory, which we
// report with std::bad_alloc, as the standard library does.
//
// OpenSSL records its errors in a per-thread queue, which keeps growing
// until someone clears it. Whatever way we report a failure, we clear the
// queue, so that a stale entry is never mistaken for what caused a later
// failure.
//
namespace openssl
{
  // Standard exception with the message formatted from the arguments, for
  // example:
  //
  // throw invalid_argument (
  //   "data of {} bytes is not a whole number of {}-byte blocks", n, b);
  //
  // Note that an alias below doesn't match the std:: exception that the
  // standard library throws. So catch the std:: type unless only we can
  // throw it.
  //
  template <std::derived_from<std::exception> E>
  class formattable_exception: public E
  {
  public:
    template <std::formattable<char>... A>
    explicit
    formattable_exception (std::format_string<A...> f, A&&... a)
      : E (std::format (f, std::forward<A> (a)...)) {}
  };

  using logic_error      = formattable_exception<std::logic_error>;
  using invalid_argument = formattable_exception<std::invalid_argument>;
  using domain_error     = formattable_exception<std::domain_error>;
  using length_error     = formattable_exception<std::length_error>;
  using out_of_range     = formattable_exception<std::out_of_range>;
  using runtime_error    = formattable_exception<std::runtime_error>;
  using range_error      = formattable_exception<std::range_error>;
  using overflow_error   = formattable_exception<std::overflow_error>;
  using underflow_error  = formattable_exception<std::underflow_error>;

  // Invalid data from outside the program, with the fault description as
  // the message. Every function that takes such data throws it, from the
  // key loading functions to open(), so that a caller has one exception to
  // handle for data that it can't trust. For example:
  //
  // throw invalid_data ("invalid {} public key: {}", type, r);
  //
  // Note that the class has only inline members and so isn't exported (see
  // export.hxx for the reason).
  //
  class invalid_data: public invalid_argument
  {
  public:
    using formattable_exception::formattable_exception;
  };

  // Return the OpenSSL error code category.
  //
  // The value of such a code is OpenSSL's packed error code, which holds the
  // library that raised the error and the reason for it (see ERR_GET_LIB()
  // and ERR_GET_REASON() for details), and its message is OpenSSL's reason
  // string, for example, "unsupported".
  //
  LIBOPENSSL_CXX_SYMEXPORT const std::error_category&
  category () noexcept;

  // OpenSSL failure, with the code that OpenSSL recorded for it and the
  // message formatted from the arguments. For example:
  //
  // throw error (last_error (), "unable to fetch digest {}", n);
  //
  // Note that the standard class appends the code's message to ours, so
  // what() returns something like "unable to fetch digest MD7: unsupported".
  //
  // Note also that the class has only inline members and so isn't exported
  // (see export.hxx for the reason).
  //
  class error: public std::system_error
  {
  public:
    template <std::formattable<char>... A>
    error (std::error_code c, std::format_string<A...> f, A&&... a)
      : system_error (c, std::format (f, std::forward<A> (a)...)) {}
  };

  // Return the latest error's code from the calling thread's OpenSSL error
  // queue and clear the queue. This is useful for reporting a failed OpenSSL
  // function that the caller calls directly, for example, on our objects'
  // native handles.
  //
  // The code is in category() unless OpenSSL recorded an error of the
  // operating system, which carries errno and so is returned in
  // std::generic_category(). If the queue is empty, which means the failed
  // function didn't say why, return OpenSSL's code for an internal error.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::error_code
  last_error () noexcept;
}
