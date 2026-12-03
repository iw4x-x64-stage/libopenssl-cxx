#pragma once

#include <iosfwd>
#include <string>

#include <libopenssl-cxx/export.hxx>

namespace openssl_cxx
{
  // Print a greeting for the specified name into the specified
  // stream. Throw std::invalid_argument if the name is empty.
  //
  LIBOPENSSL_CXX_SYMEXPORT void
  say_hello (std::ostream&, const std::string& name);
}
