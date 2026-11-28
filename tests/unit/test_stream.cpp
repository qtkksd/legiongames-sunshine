/**
 * @file tests/unit/test_stream.cpp
 * @brief Test src/stream.*
 */

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace stream {
  std::vector<uint8_t> concat_and_insert(uint64_t insert_size, uint64_t slice_size, const std::string_view &data1, const std::string_view &data2);
}

#include "../tests_common.h"

// local imports
#include <src/stream.h>

TEST(ConcatAndInsertTests, ConcatNoInsertionTest) {
  char b1[] = {'a', 'b'};
  char b2[] = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(0, 2, std::string_view {b1, sizeof(b1)}, std::string_view {b2, sizeof(b2)});
  auto expected = std::vector<uint8_t> {'a', 'b', 'c', 'd', 'e'};
  ASSERT_EQ(res, expected);
}

TEST(ConcatAndInsertTests, ConcatLargeStrideTest) {
  char b1[] = {'a', 'b'};
  char b2[] = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(1, sizeof(b1) + sizeof(b2) + 1, std::string_view {b1, sizeof(b1)}, std::string_view {b2, sizeof(b2)});
  auto expected = std::vector<uint8_t> {0, 'a', 'b', 'c', 'd', 'e'};
  ASSERT_EQ(res, expected);
}

TEST(ConcatAndInsertTests, ConcatSmallStrideTest) {
  char b1[] = {'a', 'b'};
  char b2[] = {'c', 'd', 'e'};
  auto res = stream::concat_and_insert(1, 1, std::string_view {b1, sizeof(b1)}, std::string_view {b2, sizeof(b2)});
  auto expected = std::vector<uint8_t> {0, 'a', 0, 'b', 0, 'c', 0, 'd', 0, 'e'};
  ASSERT_EQ(res, expected);
}

TEST(StreamStatusTests, ActivityAgeIsUnknownWhenUnset) {
  EXPECT_EQ(stream::activity_age_ms(0, 12345), -1);
}

TEST(StreamStatusTests, ActivityAgeIsMeasuredOnTheHostClock) {
  EXPECT_EQ(stream::activity_age_ms(1000, 1120), 120);
  EXPECT_EQ(stream::activity_age_ms(1000, 2225), 1225);
}

TEST(StreamStatusTests, ActivityAgeClampsClockSkewToZero) {
  EXPECT_EQ(stream::activity_age_ms(2000, 1500), 0);
}

TEST(StreamStatusTests, StreamingRequiresSessionAndFreshFrame) {
  EXPECT_FALSE(stream::is_streaming(0, 0));
  EXPECT_FALSE(stream::is_streaming(0, 120));
  EXPECT_FALSE(stream::is_streaming(1, -1));
  EXPECT_FALSE(stream::is_streaming(1, stream::FRAME_FRESH_MS + 1));
  EXPECT_TRUE(stream::is_streaming(1, 0));
  EXPECT_TRUE(stream::is_streaming(1, stream::FRAME_FRESH_MS));
}

TEST(StreamStatusTests, StatusSnapshotIsWellFormed) {
  const auto snapshot = stream::status();

  EXPECT_GE(snapshot.last_frame_age_ms, -1);
  EXPECT_GE(snapshot.last_input_age_ms, -1);
  EXPECT_GE(snapshot.width, 0);
  EXPECT_GE(snapshot.height, 0);
  EXPECT_GE(snapshot.fps, 0);
  EXPECT_TRUE(snapshot.codec == "unknown" || snapshot.codec == "h264" || snapshot.codec == "hevc" || snapshot.codec == "av1");
}
