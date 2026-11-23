// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above
// copyright notice, this list of conditions and the following disclaimer
// in the documentation and/or other materials provided with the
// distribution.
//     * Neither the name of Google LLC nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
// "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
// LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
// A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
// LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
// DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
// THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
// (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#ifndef COMMON_BUFFERED_STREAM_H_
#define COMMON_BUFFERED_STREAM_H_

#include <assert.h>
#include <stddef.h>

#include <algorithm>
#include <charconv>
#include <ios>
#include <ostream>
#include <string>
#include <string_view>
#include <type_traits>

#include "common/string_view.h"

namespace google_breakpad {

// A lightweight, buffered output adapter for std::ostream that is roughly 3-4x
// faster than raw std::ostream on hot paths (such as dump_syms) that emit large
// volumes of formatted text.
//
// Caveats (deliberately kept minimal rather than a general-purpose stream):
// - Callers must invoke Flush() explicitly and check its return value; the
//   destructor does not flush so I/O errors are never silently discarded.
// - Only std::dec and std::hex manipulators are supported (other ios_base
//   manipulators trigger an assertion, and std::endl/std::flush are not
//   supported).
// - C-string inputs (const char*) must be non-null.
// - Write errors are only observed when the buffer flushes (upon reaching
//   kFlushThreshold or calling Flush()), so good() stays true until then.
class BufferedStream {
 public:
  static constexpr size_t kFlushThreshold = 256 * 1024;

  explicit BufferedStream(std::ostream& stream) : stream_(stream) {
    buf_.reserve(kFlushThreshold + 1024);
  }
  BufferedStream(const BufferedStream&) = delete;
  BufferedStream& operator=(const BufferedStream&) = delete;

  bool good() const { return stream_.good(); }

  bool Flush() {
    if (!buf_.empty()) {
      stream_.write(buf_.data(), static_cast<std::streamsize>(buf_.size()));
      buf_.clear();
    }
    return stream_.good();
  }

  BufferedStream& operator<<(std::ios_base& (*manip)(std::ios_base&)) {
    assert(manip == &std::hex || manip == &std::dec);
    base_ = (manip == &std::hex) ? 16 : 10;
    return *this;
  }

  BufferedStream& operator<<(char c) { return Append({&c, 1}); }
  BufferedStream& operator<<(const char* s) { return Append(s); }
  BufferedStream& operator<<(const std::string& s) { return Append(s); }
  BufferedStream& operator<<(std::string_view s) { return Append(s); }
  BufferedStream& operator<<(StringView s) {
    return Append({s.data(), s.size()});
  }
  BufferedStream& operator<<(int v) { return WriteInt(v); }
  BufferedStream& operator<<(unsigned int v) { return WriteInt(v); }
  BufferedStream& operator<<(long v) { return WriteInt(v); }
  BufferedStream& operator<<(unsigned long v) { return WriteInt(v); }
  BufferedStream& operator<<(long long v) { return WriteInt(v); }
  BufferedStream& operator<<(unsigned long long v) { return WriteInt(v); }

 private:
  BufferedStream& Append(std::string_view sv) {
    buf_.append(sv);
    if (buf_.size() >= kFlushThreshold)
      Flush();
    return *this;
  }

  template <typename T>
  BufferedStream& WriteInt(T v) {
    if constexpr (std::is_signed_v<T>) {
      if (base_ == 16)
        return WriteInt(static_cast<std::make_unsigned_t<T>>(v));
    }
    // Big enough for any number up to 64 bits; a 64 bit number can have at
    // most 20 base-10 digits, plus an additional byte for the sign bit.
    static_assert(sizeof(T) <= 8);
    char scratch[24];
    char* end =
        std::to_chars(scratch, scratch + sizeof(scratch), v, base_).ptr;
    return Append({scratch, static_cast<size_t>(end - scratch)});
  }

  std::ostream& stream_;
  std::string buf_;
  int base_ = 10;
};

}  // namespace google_breakpad

#endif  // COMMON_BUFFERED_STREAM_H_
