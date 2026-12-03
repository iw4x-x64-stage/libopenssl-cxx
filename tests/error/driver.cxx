// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#include <print>
#include <cerrno>       // ENOENT
#include <iostream>
#include <string_view>
#include <system_error> // error_code, generic_category()

#include <openssl/err.h>
#include <openssl/evp.h>

#include <libopenssl-cxx/types.hxx>

#undef NDEBUG
#include <cassert>

using namespace std;
using namespace openssl;

// Usage: argv[0] fetch <digest>
//        argv[0] system
//        argv[0] latest
//        argv[0] empty
//
// Make OpenSSL record an error and print the code that last_error() returns
// as '<category>: <message>'. Also check that last_error() clears the
// thread's error queue.
//
// fetch
//
//   Fetch the digest, which fails if no provider implements it, and report
//   the failure with error.
//
// system
//
//   Record an operating system error (ENOENT).
//
// latest
//
//   Record two errors, of which last_error() returns the second.
//
// empty
//
//   Record no error.
//
int
main (int argc, char* argv[])
{
  assert (argc >= 2);

  const string_view m (argv[1]);

  if (m == "fetch")
  {
    assert (argc == 3);

    const char* n (argv[2]);

    try
    {
      EVP_MD* md (EVP_MD_fetch (nullptr, n, nullptr));

      if (md == nullptr)
        throw error (last_error (), "unable to fetch digest {}", n);

      println ("{}", EVP_MD_get0_name (md));
      EVP_MD_free (md);
    }
    catch (const error& e)
    {
      assert (ERR_peek_error () == 0);

      println (cerr, "error: {}", e.what ());
      return 1;
    }
  }
  else
  {
    if (m == "system")
      ERR_raise (ERR_LIB_SYS, ENOENT);
    else if (m == "latest")
    {
      ERR_raise (ERR_LIB_EVP, EVP_R_BAD_DECRYPT);
      ERR_raise (ERR_LIB_EVP, EVP_R_UNSUPPORTED_ALGORITHM);
    }
    else
      assert (m == "empty");

    const error_code c (last_error ());

    assert (ERR_peek_error () == 0);
    assert (c.category () != generic_category () || c.value () == ENOENT);

    println ("{}: {}",
             c.category ().name (),
             c.category () == generic_category () ? "ENOENT" : c.message ());
  }
}
