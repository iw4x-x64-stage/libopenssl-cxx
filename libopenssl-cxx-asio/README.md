# libopenssl-cxx-asio - OpenSSL TLS on Boost.Asio for IW4x projects.

The `libopenssl-cxx-asio` library runs the TLS sessions of `libopenssl-cxx`
over Boost.Asio streams, such as a TCP socket or Beast's `tcp_stream`. Its
`openssl::tls_stream` is itself an Asio stream, so it works wherever one
does, Beast's HTTP included.

## Usage

To start using `libopenssl-cxx-asio` in your project, add the following
`depends` value to your `manifest`, adjusting the version constraint as
appropriate:

```
depends: libopenssl-cxx-asio ^0.1.0
```

Then import the library in your `buildfile`:

```
import libs = libopenssl-cxx-asio%lib{openssl-cxx-asio}
```
