// Copyright (c) the IW4x authors (see the AUTHORS file).
// SPDX-License-Identifier: GPL-3.0-only WITH AdditionRef-IW4x-Exception-1.1

#pragma once

#include <span>
#include <string>
#include <cstddef>  // size_t
#include <cstdint>  // uint8_t, uint64_t
#include <string_view>

#include <openssl/types.h>

#include <libopenssl-cxx/types.hxx>

#include <libopenssl-cxx/export.hxx>

namespace openssl
{
  // Symmetric cipher algorithm, such as AES-256-GCM, fetched from the
  // providers loaded into OpenSSL's default library context.
  //
  // The name selects the cipher together with its key size and its mode of
  // operation. As with digest_algorithm, the object is best kept around for
  // repeated use and can be shared between threads and copied cheaply (see
  // digest_algorithm for details).
  //
  // Note that the only operations on a moved-from object are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT cipher_algorithm
  {
  public:
    // Fetch the algorithm by name (for example, "AES-256-GCM") using the
    // property query, if any (for example, "fips=yes"). Throw error if no
    // loaded provider implements the algorithm.
    //
    // Note that the constructor is not explicit, so that a name can be passed
    // where an algorithm is expected (see digest_algorithm for details).
    //
    cipher_algorithm (const char* name, const char* properties = nullptr);

    // Return the algorithm's name as the provider spells it.
    //
    const char*
    name () const noexcept;

    // Return the property query used to fetch the algorithm, which is empty
    // if there was none.
    //
    const std::string&
    properties () const noexcept {return properties_;}

    // Return the key size in bytes.
    //
    std::size_t
    key_size () const noexcept;

    // Return the default size in bytes of the initialization vector (IV),
    // which is 0 if the mode takes none (ECB). An authenticated mode
    // normally takes other sizes as well (see cipher_context for details).
    //
    std::size_t
    iv_size () const noexcept;

    // Return the block size in bytes. A block mode (ECB, CBC) pads the data
    // to a whole number of blocks. The size is 1 for a stream cipher and for
    // the modes that turn a block cipher into one (CTR, GCM). Note that OCB
    // reports its cipher's block size even though it takes data of any
    // size.
    //
    std::size_t
    block_size () const noexcept;

    // Return true if the algorithm is an authenticated encryption with
    // associated data (AEAD), such as AES-256-GCM or ChaCha20-Poly1305,
    // which also produces a tag that the decryption verifies.
    //
    bool
    aead () const noexcept;

    const EVP_CIPHER*
    native_handle () const noexcept {return cipher_;}

    cipher_algorithm (const cipher_algorithm&);
    cipher_algorithm (cipher_algorithm&&) noexcept;
    cipher_algorithm& operator= (const cipher_algorithm&);
    cipher_algorithm& operator= (cipher_algorithm&&) noexcept;

    ~cipher_algorithm ();

  private:
    EVP_CIPHER* cipher_;
    std::string properties_;
  };

  enum class cipher_direction: std::uint8_t
  {
    encrypt,
    decrypt
  };

  // Padding of the data that a block mode encrypts, which the other modes
  // ignore. The PKCS#7 padding (RFC 5652, 6.3) adds
  // between 1 and block size bytes, each the number of bytes added, so the
  // decryption knows how many to remove. Without padding the data must be a
  // whole number of blocks.
  //
  enum class cipher_padding: std::uint8_t
  {
    pkcs7,
    none
  };

  // Incremental encryption and decryption.
  //
  // The context takes the data in parts of any size and the result is the
  // same however the data is split into parts. Each update() call writes
  // whatever output OpenSSL has for it, which may be a little more than
  // its input or a little less, since a block mode only encrypts whole
  // blocks (see update_bound() for the limit). Once finished, the context
  // can only be reset.
  //
  // The data can also be transformed in place, which saves a copy when the
  // input is not needed afterwards (see update_in_place() for the
  // conditions).
  //
  // An authenticated mode (see cipher_algorithm::aead()) also takes the
  // associated data, which it authenticates without encrypting, and then
  // produces the tag when encrypting and verifies it when decrypting. We
  // support the modes that take the associated data before the data and the
  // tag after it, such as GCM and ChaCha20-Poly1305. The ones that need the
  // data size or the tag upfront, such as CCM and SIV, are not supported,
  // and neither are the key wrap modes.
  //
  // Never use the same key and IV twice for different data. In a stream
  // mode (CTR, GCM) the two ciphertexts then give away the XOR of the two
  // plaintexts, and GCM also gives away what it takes to forge tags. So an IV
  // that is not random should come from a counter.
  //
  // For example:
  //
  // cipher_context e (cipher_algorithm ("AES-256-GCM"),
  //                   cipher_direction::encrypt,
  //                   key,
  //                   iv);
  //
  // e.update_aad (header);
  //
  // string c (e.update_bound (data.size ()), '\0');
  // size_t n (e.update (data, c));
  // n += e.finish (span<char> (c).subspan (n));
  // c.resize (n);
  //
  // string t (e.tag ());
  //
  // Note that the only operations on a moved-from context are destruction
  // and assignment.
  //
  class LIBOPENSSL_CXX_SYMEXPORT cipher_context
  {
  public:
    // Start encrypting or decrypting with the key and the IV.
    //
    // The key must be of the algorithm's key size, unless the cipher takes
    // keys of various sizes (such as RC4), in which case any size that it
    // supports will do. The IV must be of the algorithm's IV size, except
    // for an authenticated mode, which takes any size that the mode supports
    // (for example, any non-zero size for GCM).
    //
    // Note that the padding only applies to block modes, where it is
    // required when decrypting if it was used when encrypting.
    //
    cipher_context (const cipher_algorithm&,
                    cipher_direction,
                    std::string_view key,
                    std::string_view iv,
                    cipher_padding = cipher_padding::pkcs7);

    // Append the next part of the associated data of an authenticated mode.
    // All of it must be appended before any of the data.
    //
    void
    update_aad (std::string_view);

    // Return the size of the output buffer that update() requires for n
    // bytes of input.
    //
    std::size_t
    update_bound (std::size_t n) const noexcept;

    // Encrypt or decrypt the next part of the data from the input into the
    // output, which must have at least update_bound() bytes for the input
    // size and must not overlap the input, and return the number of bytes
    // written.
    //
    std::size_t
    update (std::string_view in, std::span<char> out);

    // Transform the next part of the data in place, writing the output over
    // the input from its beginning, and return the number of bytes written,
    // which never exceeds the input size.
    //
    // Note that OpenSSL only transforms in place if the context holds none
    // of the earlier input back. So with a block mode every earlier part
    // must be a whole number of blocks. Decryption with padding holds back
    // the last block in case it is the padded one, so it can only be in
    // place in a single call, which writes all but the last block (finish()
    // writes the rest).
    //
    std::size_t
    update_in_place (std::span<char>);

    // Finish the operation, writing the rest of the output, and return the
    // number of bytes written. The output must have room for finish_bound()
    // bytes. When decrypting with an authenticated mode, the tag must be set
    // before (see set_tag()).
    //
    // Throw invalid_data if the decrypted data turns out to be invalid,
    // which is the case if the tag doesn't match, if the padding is not
    // valid, or if the ciphertext of a block mode is not a whole number of
    // blocks. If the tag doesn't match, then nothing that update() wrote is
    // authentic and the caller must discard all of it.
    //
    // Throw std::invalid_argument if the data encrypted with a block mode
    // without padding is not a whole number of blocks.
    //
    std::size_t
    finish (std::span<char> out);

    // Return the output size that finish() requires, which is at most the
    // block size. This is the input that the context holds back, together
    // with the padding when encrypting with it.
    //
    std::size_t
    finish_bound () const noexcept;

    // Return the first n bytes of the tag of an authenticated encryption.
    // The operation must be finished and n must be in the range from 1 to
    // 16, where shorter tags are weaker. Some modes, such as OCB, only
    // produce 16-byte tags.
    //
    std::string
    tag (std::size_t n = 16) const;

    // Set the tag of an authenticated decryption, which finish() verifies.
    // The tag must be set before the operation is finished and its size
    // must be in the range from 1 to 16 (see tag() for details).
    //
    void
    set_tag (std::string_view);

    // Return true if the operation is finished.
    //
    bool
    finished () const noexcept {return finished_;}

    // Reset to the state after construction, with the same key and the new
    // IV, to encrypt or decrypt other data (see the constructor for the IV
    // requirements).
    //
    void
    reset (std::string_view iv);

    const cipher_algorithm&
    algorithm () const noexcept {return algorithm_;}

    cipher_direction
    direction () const noexcept {return direction_;}

    EVP_CIPHER_CTX*
    native_handle () const noexcept {return ctx_;}

    cipher_context (cipher_context&&) noexcept;
    cipher_context& operator= (cipher_context&&) noexcept;

    cipher_context (const cipher_context&) = delete;
    cipher_context& operator= (const cipher_context&) = delete;

    ~cipher_context ();

  private:
    // Set the IV, changing its size first if it differs from the current
    // one (see the constructor for details).
    //
    void
    set_iv (std::string_view);

  private:
    cipher_algorithm  algorithm_;
    EVP_CIPHER_CTX*   ctx_;
    cipher_direction  direction_;
    cipher_padding    padding_;
    std::uint64_t     size_;     // Data size so far.
    std::uint64_t     written_;  // Output size so far.
    bool              updated_;  // Data was appended.
    bool              tag_set_;  // Tag of the decryption was set.
    bool              finished_;
  };

  // Return the encrypted size of n bytes of data. It is n, except that a
  // block mode with padding pads it to the next whole number of blocks (see
  // cipher_padding).
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  encrypted_size (const cipher_algorithm&,
                  std::size_t n,
                  cipher_padding = cipher_padding::pkcs7) noexcept;

  // Encrypt the whole data and return the result. The algorithm must not be
  // an authenticated mode (see seal() for those) and the key and IV must
  // meet the requirements of cipher_context. Throw std::invalid_argument if
  // the data of a block mode without padding is not a whole number of
  // blocks.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  encrypt (const cipher_algorithm&,
           std::string_view key,
           std::string_view iv,
           std::string_view data,
           cipher_padding = cipher_padding::pkcs7);

  // Decrypt the whole data and return the result. The algorithm must not be
  // an authenticated mode (see open() for those). Throw invalid_data if the
  // data is invalid (see cipher_context::finish() for details).
  //
  // Note that without authentication there is no telling whether someone
  // tampered with the data. The wrong key or data normally fails the padding
  // check, but not always, and telling someone who can choose the data that
  // its padding is invalid lets them decrypt it (the padding oracle attack).
  // So prefer an authenticated mode.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  decrypt (const cipher_algorithm&,
           std::string_view key,
           std::string_view iv,
           std::string_view data,
           cipher_padding = cipher_padding::pkcs7);

  // Encrypt the whole data with an authenticated mode and return the result
  // followed by the tag of tag_size bytes (see cipher_context::tag() for the
  // range). The associated data is authenticated but not encrypted.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  seal (const cipher_algorithm&,
        std::string_view key,
        std::string_view iv,
        std::string_view aad,
        std::string_view data,
        std::size_t tag_size = 16);

  // Decrypt the result of seal() and return the data. Throw invalid_data if
  // the result is shorter than the tag or if the tag doesn't match, which
  // means that the result, the associated data, the key, or the IV is not
  // what was sealed.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::string
  open (const cipher_algorithm&,
        std::string_view key,
        std::string_view iv,
        std::string_view aad,
        std::string_view sealed,
        std::size_t tag_size = 16);

  // The whole-data functions above have in-place counterparts, which
  // transform the data where it is and return the result size, with the
  // result written from the buffer's beginning. They throw the same exceptions, after which
  // the buffer contents are unspecified, since some of the data may already
  // be transformed.
  //

  // Encrypt the buffer's first n bytes. The buffer must have room for the
  // result (see encrypted_size()).
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  encrypt_in_place (const cipher_algorithm&,
                    std::string_view key,
                    std::string_view iv,
                    std::span<char> buffer,
                    std::size_t n,
                    cipher_padding = cipher_padding::pkcs7);

  // Decrypt the data. The result is never larger.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  decrypt_in_place (const cipher_algorithm&,
                    std::string_view key,
                    std::string_view iv,
                    std::span<char> data,
                    cipher_padding = cipher_padding::pkcs7);

  // Seal the buffer's first n bytes. The buffer must have room for the tag
  // after them.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  seal_in_place (const cipher_algorithm&,
                 std::string_view key,
                 std::string_view iv,
                 std::string_view aad,
                 std::span<char> buffer,
                 std::size_t n,
                 std::size_t tag_size = 16);

  // Open the sealed data. The result is the data without the tag. If the
  // tag doesn't match, the data is wiped before invalid_data is thrown, so
  // that nobody sees the decrypted data that failed authentication.
  //
  LIBOPENSSL_CXX_SYMEXPORT std::size_t
  open_in_place (const cipher_algorithm&,
                 std::string_view key,
                 std::string_view iv,
                 std::string_view aad,
                 std::span<char> sealed,
                 std::size_t tag_size = 16);
}
