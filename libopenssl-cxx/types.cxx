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
    // Take the latest error, which normally comes from the function that we
    // called. The earlier ones, if any, come from the functions that it
    // called and only add details to the same failure.
    //
    const unsigned long e (ERR_peek_last_error ());
    ERR_clear_error ();

    if (e == 0)
      return error_code (ERR_PACK (ERR_LIB_NONE, 0, ERR_R_INTERNAL_ERROR),
                         category ());

    // An operating system error has ERR_SYSTEM_FLAG, the top bit of a 32-bit
    // code, and keeps errno in the bits below it.
    //
    if (ERR_SYSTEM_ERROR (e))
      return error_code (ERR_GET_REASON (e), generic_category ());

    // Any other code fits into an int, since the library takes bits 23 to 30
    // and the reason the bits below them.
    //
    return error_code (static_cast<int> (e), category ());
  }
}
