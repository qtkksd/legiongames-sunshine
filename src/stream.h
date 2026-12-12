/**
 * @file src/stream.h
 * @brief Declarations for the streaming protocols.
 */
#pragma once

// standard includes
#include <cstdint>
#include <string>
#include <utility>

// lib includes
#include <boost/asio.hpp>

// local includes
#include "audio.h"
#include "crypto.h"
#include "rtsp.h"
#include "video.h"

namespace stream {
  constexpr auto VIDEO_STREAM_PORT = 9;  ///< GameStream base-port offset used for the video UDP stream.
  constexpr auto CONTROL_PORT = 10;  ///< GameStream base-port offset used for the control channel.
  constexpr auto AUDIO_STREAM_PORT = 11;  ///< GameStream base-port offset used for the audio UDP stream.

  /**
   * @brief Freshness window used to decide whether a live stream is still producing frames.
   * @details A frame older than this window is treated as a stalled encoder, even while the
   *          RTSP client stays connected.
   */
  constexpr std::int64_t FRAME_FRESH_MS = 2000;

  /**
   * @brief Live stream activity snapshot reported by the authenticated stream-status API.
   * @details All ages are measured with the host steady clock, so controller clock skew is
   *          irrelevant. Negative ages mean "activity never happened since the clock was reset".
   */
  struct status_t {
    std::int64_t last_frame_age_ms {-1};  ///< Age of the newest video frame handed to the network sender, or -1 when no frame was sent.
    std::int64_t last_input_age_ms {-1};  ///< Age of the newest client input packet, or -1 when no input arrived.
    int width {0};  ///< Negotiated capture width in pixels, or 0 when no stream is running.
    int height {0};  ///< Negotiated capture height in pixels, or 0 when no stream is running.
    int fps {0};  ///< Negotiated capture frame rate, or 0 when no stream is running.
    std::string codec {"unknown"};  ///< Negotiated video codec name, or "unknown" when no stream is running.
  };

  /**
   * @brief Compute the age of a recorded activity timestamp.
   *
   * @param timestamp_ms Activity timestamp in steady-clock milliseconds, or 0 when the activity never happened.
   * @param now_ms Current steady-clock time in milliseconds.
   * @return Non-negative age in milliseconds, or -1 when the timestamp is unset.
   */
  inline std::int64_t activity_age_ms(std::int64_t timestamp_ms, std::int64_t now_ms) {
    if (timestamp_ms == 0) {
      return -1;
    }

    // Guard against a clock read that happens before the stored timestamp.
    return now_ms > timestamp_ms ? now_ms - timestamp_ms : 0;
  }

  /**
   * @brief Decide whether a stream counts as active for the status API.
   * @details A stream is active only while an RTSP session is attached and a frame was
   *          handed to the network sender within the freshness window.
   *
   * @param session_count Number of live RTSP sessions.
   * @param last_frame_age_ms Age of the newest sent frame, or -1 when no frame was sent.
   * @return True when a session is live and a frame was sent recently.
   */
  inline bool is_streaming(int session_count, std::int64_t last_frame_age_ms) {
    return session_count > 0 && last_frame_age_ms >= 0 && last_frame_age_ms <= FRAME_FRESH_MS;
  }

  /**
   * @brief Take a snapshot of the live stream activity clocks and capture parameters.
   * @return Current activity ages and negotiated capture parameters.
   */
  status_t status();

  struct session_t;

  /**
   * @brief Stream configuration shared by capture and network senders.
   */
  struct config_t {
    audio::config_t audio;  ///< Audio capture configuration for the stream.
    video::config_t monitor;  ///< Video capture and encoder configuration for the selected monitor.

    int packetsize;  ///< Maximum payload size for network packets.
    int minRequiredFecPackets;  ///< Minimum recovery packets required before FEC is emitted.
    int mlFeatureFlags;  ///< Moonlight feature flags negotiated for this session.
    int controlProtocolType;  ///< GameStream control protocol variant selected by the client.
    int audioQosType;  ///< Audio QoS type.
    int videoQosType;  ///< Video QoS type.

    uint32_t encryptionFlagsEnabled;  ///< Bitmask of GameStream encryption features enabled for the session.

    std::optional<int> gcmap;  ///< Optional game-controller mapping override from the launch request.
  };

  namespace session {
    /**
     * @brief Enumerates supported state options.
     */
    enum class state_e : int {
      STOPPED,  ///< The session is stopped
      STOPPING,  ///< The session is stopping
      STARTING,  ///< The session is starting
      RUNNING,  ///< The session is running
    };

    /**
     * @brief Allocate and initialize platform input state for a stream.
     *
     * @param config Configuration values to apply.
     * @param launch_session Launch session.
     * @return Allocated object or identifier, or an error value on failure.
     */
    std::shared_ptr<session_t> alloc(config_t &config, rtsp_stream::launch_session_t &launch_session);
    /**
     * @brief Start a streaming session for the supplied peer address.
     *
     * @param session Active streaming or pairing session for the request.
     * @param addr_string Addr string.
     * @return Start status.
     */
    int start(session_t &session, const std::string &addr_string);
    /**
     * @brief Stop a streaming session and prevent more packets from being queued.
     *
     * @param session Active streaming or pairing session for the request.
     */
    void stop(session_t &session);
    /**
     * @brief Wait for worker threads owned by the session to exit.
     *
     * @param session Active streaming or pairing session for the request.
     */
    void join(session_t &session);
    /**
     * @brief Platform handle returned from stream setup.
     *
     * @param session Active streaming or pairing session for the request.
     * @return Current lifecycle state for the stream session.
     */
    state_e state(session_t &session);
    /**
     * @brief Return the paired client certificate for a stream session.
     *
     * @param session Active streaming or pairing session for the request.
     * @return PEM certificate associated with the session's client.
     */
    const std::string &client_cert(session_t &session);
  }  // namespace session
}  // namespace stream
