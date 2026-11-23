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

#ifdef HAVE_CONFIG_H
#include <config.h>  // Must come first
#endif

#include "common/buffered_stream.h"

#include <stdint.h>

#include <ios>
#include <limits>
#include <ostream>
#include <sstream>
#include <streambuf>
#include <string>
#include <string_view>
#include <vector>

#include "breakpad_googletest_includes.h"

namespace {

using google_breakpad::BufferedStream;
using google_breakpad::StringView;

class RecordingStreamBuf : public std::streambuf {
 public:
  const std::vector<std::string>& writes() const { return writes_; }

 protected:
  std::streamsize xsputn(const char* s, std::streamsize count) override {
    writes_.emplace_back(s, static_cast<size_t>(count));
    return count;
  }

  int_type overflow(int_type ch) override {
    if (ch != traits_type::eof()) {
      writes_.emplace_back(1, traits_type::to_char_type(ch));
    }
    return ch;
  }

 private:
  std::vector<std::string> writes_;
};

// Default std::streambuf has no put area and overflow() returns eof(), so
// std::ostream::write() fails and sets badbit.
class FailingStreamBuf : public std::streambuf {};

TEST(BufferedStream, BuffersUntilFlushThreshold) {
  RecordingStreamBuf buf;
  std::ostream os(&buf);
  BufferedStream stream(os);

  // Multiple writes staying below kFlushThreshold remain buffered.
  constexpr std::string_view kPrefix = "hello";
  stream << kPrefix;
  stream << std::string(BufferedStream::kFlushThreshold - kPrefix.size() - 1,
                        'a');
  EXPECT_TRUE(buf.writes().empty());

  // Reaching kFlushThreshold triggers a single batched write.
  stream << '!';
  ASSERT_EQ(buf.writes().size(), size_t{1});
  EXPECT_EQ(buf.writes()[0].size(), BufferedStream::kFlushThreshold);
  EXPECT_TRUE(buf.writes()[0].starts_with(kPrefix));
  EXPECT_EQ(buf.writes()[0].back(), '!');

  // Subsequent writes buffer again until explicit Flush().
  stream << "tail";
  EXPECT_EQ(buf.writes().size(), size_t{1});
  EXPECT_TRUE(stream.Flush());
  ASSERT_EQ(buf.writes().size(), size_t{2});
  EXPECT_EQ(buf.writes()[1], "tail");

  // Flushing an empty buffer does not issue an underlying write.
  EXPECT_TRUE(stream.Flush());
  EXPECT_EQ(buf.writes().size(), size_t{2});

  // A single write exceeding kFlushThreshold flushes immediately.
  stream << std::string(BufferedStream::kFlushThreshold + 10, 'z');
  ASSERT_EQ(buf.writes().size(), size_t{3});
  EXPECT_EQ(buf.writes()[2].size(), BufferedStream::kFlushThreshold + 10);
  EXPECT_TRUE(stream.Flush());
  EXPECT_EQ(buf.writes().size(), size_t{3});
}

TEST(BufferedStream, FormattingAndBaseManipulators) {
  auto emit = [](auto& out) {
    out << 'A';
    out << "Hello";
    out << std::string("std::string");
    out << std::string_view("std::string_view_extra").substr(0, 16);
    out << StringView("StringView_extra", 10);
    out << 0;
    out << 42;
    out << -17;
    out << std::hex;
    out << 0;
    out << 0xdeadbeefu;
    out << -1;
    out << -1L;
    out << -1LL;
    out << std::numeric_limits<uint64_t>::max();
    out << std::dec;
    out << 0x100UL;
    out << std::numeric_limits<int64_t>::min();
    out << std::numeric_limits<uint64_t>::max();
  };

  std::ostringstream expected;
  emit(expected);

  RecordingStreamBuf buf;
  std::ostream os(&buf);
  BufferedStream stream(os);
  emit(stream);
  EXPECT_TRUE(buf.writes().empty());
  EXPECT_TRUE(stream.Flush());

  ASSERT_EQ(buf.writes().size(), size_t{1});
  EXPECT_EQ(buf.writes()[0], expected.str());
}

TEST(BufferedStream, PropagatesStreamErrors) {
  // Pre-failed stream.
  {
    std::ostringstream oss;
    oss.setstate(std::ios::badbit);
    BufferedStream stream(oss);
    EXPECT_FALSE(stream.good());
    EXPECT_FALSE(stream.Flush());
  }

  // Failure on explicit Flush() after buffered writes.
  {
    FailingStreamBuf failing_buf;
    std::ostream os(&failing_buf);
    BufferedStream stream(os);
    stream << "buffered";
    EXPECT_TRUE(stream.good());
    EXPECT_FALSE(stream.Flush());
    EXPECT_FALSE(stream.good());
  }

  // Failure on automatic threshold flush.
  {
    FailingStreamBuf failing_buf;
    std::ostream os(&failing_buf);
    BufferedStream stream(os);
    stream << std::string(BufferedStream::kFlushThreshold - 1, 'a');
    EXPECT_TRUE(stream.good());
    stream << 'b';
    EXPECT_FALSE(stream.good());
    EXPECT_FALSE(stream.Flush());
  }
}

}  // namespace
