// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <libopenssl-cxx/types.hxx>

#include <string>

#include <openssl/err.h>

using namespace std;

namespace openssl
{
  namespace
  {
    class openssl_category: public error_category
    {
    public:
      virtual const char*
      name () const noexcept override
      {
        return "openssl";
      }

      virtual string
      message (int c) const override
      {
        const char* r (
          ERR_reason_error_string (static_cast<unsigned long> (c)));

        return r != nullptr ? r : "unknown error";
      }
    };
  }

  const error_category&
  category () noexcept
  {
    static const openssl_category r;
    return r;
  }

  error_code
  last_error () noexcept
  {
    // Take the latest error, which comes from the function that we called.
    // The earlier ones, if any, come from the functions that it called, and
    // they only add details to the same failure.
    //
    const unsigned long e (ERR_peek_last_error ());
    ERR_clear_error ();

    if (e == 0)
      return error_code (ERR_PACK (ERR_LIB_NONE, 0, ERR_R_INTERNAL_ERROR),
                         category ());

    // An operating system error has the flag in the int's sign bit and keeps
    // errno in the reason.
    //
    if (ERR_SYSTEM_ERROR (e))
      return error_code (ERR_GET_REASON (e), generic_category ());

    return error_code (static_cast<int> (e), category ());
  }
}
