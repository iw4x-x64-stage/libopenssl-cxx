# libopenssl-cxx - OpenSSL cryptography and TLS for IW4x projects.

The `libopenssl-cxx` library is a C++ interface to the cryptography of
OpenSSL's `libcrypto` and to the TLS of its `libssl`. It holds each OpenSSL object in a C++ object that
frees it, fetches the algorithms by name from the OpenSSL providers, and
reports every OpenSSL failure as a C++ exception, leaving the thread's error
queue empty.

## Usage

To start using `libopenssl-cxx` in your project, add the following `depends`
value to your `manifest`, adjusting the version constraint as appropriate:

```
depends: libopenssl-cxx ^0.1.0
```

Then import the library in your `buildfile`:

```
import libs = libopenssl-cxx%lib{openssl-cxx}
```
