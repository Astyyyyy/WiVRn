/*
 * WiVRn VR streaming
 * Copyright (C) 2022  Guillaume Meunier <guillaume.meunier@centraliens.net>
 * Copyright (C) 2022  Patrick Nicolas <patricknicolas@laposte.net>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#pragma once

#include "wivrn_ipc.h"
#include "wivrn_multipath.h"
#include "wivrn_packets.h"
#include "wivrn_shard_cache.h"
#include "wivrn_sockets.h"

#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <stdexcept>
#include <stop_token>
#include <system_error>

namespace wivrn
{
class incorrect_pin : public std::runtime_error
{
public:
	incorrect_pin();
};

class wivrn_connection
{
public:
	enum class encryption_state
	{
		disabled,
		enabled,
		pairing,
	};

private:
	typed_socket<TCP, from_headset::packets, to_headset::packets> control;
	typed_socket<UDP, from_headset::packets, to_headset::packets> stream;
	// Secondary path (USB next to Wi-Fi, or the reverse). -1 when multipath is
	// not active, which is also the state after a failed negotiation.
	typed_socket<UDP, from_headset::packets, to_headset::packets> secondary{-1};

	// The stream AES material is needed again to bring the secondary socket up.
	struct stream_key_material
	{
		std::array<uint8_t, 16> key;
		std::array<uint8_t, 8> receive_iv_header;
		std::array<uint8_t, 8> send_iv_header;
	};
	std::optional<stream_key_material> _stream_keys;

	std::optional<multipath::config> _multipath_config;
	std::unique_ptr<multipath::scheduler> _multipath_scheduler;
	std::unique_ptr<multipath::shard_cache> _multipath_cache;
	// Held while planning and submitting so the encoder threads for the two
	// eyes and the alpha stream cannot interleave a batch across paths.
	std::mutex _video_send_mutex;
	std::array<multipath::nack, 2> _multipath_nacks{};
	uint8_t _multipath_nack_count = 0;
	// Read by the encoder threads without the send lock, and set from the
	// session thread as soon as the secondary path is confirmed.
	std::atomic<bool> _multipath_active{false};
	// Published for the lock-free senders of non-video stream packets: -1 none,
	// 0 primary, 1 secondary. Updated where the scheduler state is updated.
	std::atomic<int8_t> _uplink_path_index{-1};

	// Shard 0 carries view information and the last shard carries frame timing.
	// Both are needed when a shard is sent again later, by which time the
	// encoder's copy of the shard is gone; only these two kinds are remembered.
	struct shard_template
	{
		multipath::shard_key key;
		std::optional<to_headset::video_stream_data_shard::view_info_t> view_info;
		std::optional<to_headset::video_stream_data_shard::timing_info_t> timing_info;
	};
	std::deque<shard_template> _templates;

	// A non-video stream send that the secondary path could not take is a
	// bandwidth event, not a session failure. It is recorded here and acted on
	// by the video path, which holds the lock the scheduler needs; closing the
	// socket from the sender thread would race with an encoder submit.
	std::atomic<bool> _multipath_send_failed{false};

	uint64_t _multipath_batches = 0;
	uint64_t _multipath_duplicated_bytes = 0;
	uint64_t _multipath_retransmitted_bytes = 0;
	uint32_t _multipath_pending_strikes = 0;
	std::chrono::steady_clock::time_point _multipath_log_next{};
	// Host egress counters per path: the kernel and device queue that receiver
	// feedback cannot report. An empty interface name means no probe for it.
	std::array<std::string, 2> _multipath_tx_ifaces{};
	std::array<uint64_t, 2> _multipath_tx_drops{};
	std::array<uint64_t, 2> _multipath_tx_qdisc_drops{};
	std::array<uint64_t, 2> _multipath_tx_backlog{};
	std::array<bool, 2> _multipath_tx_qdisc_off{};
	std::chrono::steady_clock::time_point _multipath_tx_sysfs_next{};
	std::chrono::steady_clock::time_point _multipath_tx_qdisc_next{};
	bool _multipath_tx_resolved = false;
	bool _multipath_tx_reported = false;
	// The client offers its secondary endpoint before the stream handshake, so
	// the offer can arrive while the handshake itself is still being checked.
	std::optional<from_headset::multipath_offer> _multipath_early_offer;

	// Secondary bring-up finishes after the session is live: the headset only
	// introduces itself on the secondary socket once it has the accept, and the
	// accept reaches it in the same batch as the handshake that starts the
	// session. A blocking wait here therefore runs out before the answer can
	// exist, so confirmation is completed from the session poll loop instead.
	struct multipath_secondary_pending
	{
		sockaddr_in6 peer{};
		std::string describe; // server endpoint the headset was told to reach
		std::string iface; // which of our own interfaces owns that endpoint
		std::string peer_seen; // first source address seen on the socket
		std::string first_error;
		std::chrono::steady_clock::time_point deadline{};
		int datagrams = 0;
		int peer_mismatch = 0;
		int unusable = 0;
	};
	std::optional<multipath_secondary_pending> _multipath_secondary;

	const shard_template * find_template(multipath::shard_key key) const;
	void remember_template(const to_headset::video_stream_data_shard & shard);
	to_headset::video_stream_data_shard shard_from_cache(const multipath::shard_cache::entry & entry) const;
	// Serialize cached shards and submit them on one path. Returns the number of
	// shards the kernel accepted and their wire bytes.
	size_t submit_cached(multipath::path_index path,
	                     std::span<multipath::shard_cache::entry *> entries,
	                     bool blocking,
	                     udp_batch_result * ledger,
	                     std::chrono::steady_clock::time_point now);
	std::atomic<bool> active = false;
	std::string pin;
	encryption_state state;

	from_headset::headset_info_packet info_packet;

	void init(std::stop_token stop_token, std::function<void()> tick = []() {});

	// Secondary endpoint negotiation on the session-bound control socket, plus
	// the nonblocking per-path submission machinery used by send_video_batch.
	void multipath_configure();
	// Returns a control packet consumed while waiting for the offer, if any; the
	// caller must treat it as normal session traffic rather than lose it.
	std::optional<from_headset::packets> multipath_negotiate(std::stop_token stop_token, const std::function<void()> & tick, const sockaddr_in6 & server_address);
	void send_video_batch_multipath(std::span<to_headset::video_stream_data_shard> shards, udp_batch_result & result, std::chrono::steady_clock::time_point now);
	void multipath_flush_pending(udp_batch_result & result, std::chrono::steady_clock::time_point now, bool allow_blocking);
	void multipath_flush_retransmissions(udp_batch_result & result, std::chrono::steady_clock::time_point now);
	void multipath_disable(const char * reason);
	// Secondary socket traffic after the accept: confirm the headset on it, or
	// give up and keep the session single-link. Never throws.
	void multipath_poll_secondary();
	// One line a second by default: what the scheduler believes about each path
	// plus what the sender spent on duplication and retransmission. Throttled
	// here so it cannot land on the video send path at batch cadence.
	void multipath_log_state(std::chrono::steady_clock::time_point now);
	void multipath_sample_tx_queues(std::chrono::steady_clock::time_point now);
	void multipath_confirm_secondary(const sockaddr_in6 & peer_address);
	void multipath_abandon_secondary(const char * reason);

public:
	wivrn_connection(std::stop_token stop_token, encryption_state state, std::string pin, TCP && tcp);
	wivrn_connection(const wivrn_connection &) = delete;
	wivrn_connection & operator=(const wivrn_connection &) = delete;

	bool has_stream() const
	{
		return stream;
	}

	// Multipath is only ever an addition: single-link operation is preserved
	// when it is disabled, unavailable or failed to negotiate.
	bool multipath_active() const
	{
		return _multipath_active;
	}

	std::string multipath_state() const;

	void handle_multipath_feedback(const from_headset::multipath_feedback & packet);

	// Path chosen for the server's non-video stream packets, when steering is on.
	std::optional<multipath::path_index> uplink_path() const;

	bool is_active()
	{
		return active;
	}
	void reset(std::stop_token stop, TCP && tcp, std::function<void()> tick = {});
	void shutdown();

	template <typename T>
	void send_control(T && packet)
	{
		try
		{
			if (active)
				control.send(std::forward<T>(packet));
		}
		catch (...)
		{
			active = false;
			throw;
		}
	}

	template <typename T>
	void send_stream(T && packet)
	{
		try
		{
			if (active)
			{
				auto path = uplink_path();
				if (path && *path == multipath::secondary && secondary)
				{
					try
					{
						secondary.send(std::forward<T>(packet));
						return;
					}
					catch (const std::exception &)
					{
						// Nonblocking secondary, so this is a full socket buffer
						// or a dead path: the primary carries the packet.
						_multipath_send_failed.store(true);
						_uplink_path_index.store(-1);
					}
				}

				if (stream)
					stream.send(std::forward<T>(packet));
				else
					control.send(std::forward<T>(packet));
			}
		}
		catch (...)
		{
			active = false;
			throw;
		}
	}

	void send_video_batch(std::span<to_headset::video_stream_data_shard> shards, udp_batch_result & result)
	{
		result = {};
		try
		{
			if (not active)
				return;
			if (not stream)
				throw std::runtime_error("UDP video stream unavailable");
			if (_multipath_active)
			{
				std::lock_guard lock(_video_send_mutex);
				send_video_batch_multipath(shards, result, std::chrono::steady_clock::now());
				return;
			}
			// Single link: exactly the pre-multipath submission below.
			// Serialized spans can refer to shard metadata as well as payload.
			// Both arrays stay valid until the final sendmmsg completes.
			thread_local std::vector<serialization_packet> packets;
			if (packets.size() < shards.size())
				packets.resize(shards.size());
			for (size_t i = 0; i < shards.size(); ++i)
				decltype(stream)::serialize(packets[i], shards[i]);
			result = stream.send_many_counted(std::span(packets).first(shards.size()));
			if (result.error)
				throw std::system_error{result.error, std::generic_category()};
		}
		catch (...)
		{
			active = false;
			throw;
		}
	}

	std::optional<from_headset::packets> poll_control(int timeout);

	const from_headset::headset_info_packet & info()
	{
		return info_packet;
	}

	template <typename T>
	int poll(T && visitor, int timeout)
	{
		// Before the descriptors are collected: giving up closes the socket, and
		// a descriptor captured here would then report an error on a closed one.
		// Secondary bring-up is finished here so it cannot hold up the session
		// handshake; while it is outstanding, traffic on that socket is not
		// session traffic, and this check needs no syscall.
		if (_multipath_secondary && std::chrono::steady_clock::now() >= _multipath_secondary->deadline)
			multipath_abandon_secondary("no handshake on the secondary socket");

		pollfd fds[4] = {};
		fds[0].events = POLLIN;
		fds[0].fd = stream.get_fd();
		fds[1].events = POLLIN;
		fds[1].fd = control.get_fd();
		fds[2].fd = wivrn_ipc_socket_monado->get_fd();
		fds[2].events = POLLIN;
		// -1 when multipath is off: poll() ignores that entry, so single-link
		// sessions behave exactly as before.
		fds[3].events = POLLIN;
		fds[3].fd = secondary.get_fd();

		while (auto packet = stream.receive_pending())
			std::visit(std::forward<T>(visitor), std::move(*packet));
		if (not _multipath_secondary)
		{
			while (auto packet = secondary.receive_pending())
				std::visit(std::forward<T>(visitor), std::move(*packet));
		}
		while (auto packet = control.receive_pending())
			std::visit(std::forward<T>(visitor), std::move(*packet));

		int r = ::poll(fds, std::size(fds), timeout);
		if (r < 0)
			throw std::system_error(errno, std::system_category());

		if (fds[0].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on stream socket");

		if (fds[1].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on control socket");

		if (fds[2].revents & (POLLHUP | POLLERR))
			throw std::runtime_error("Error on IPC socket");

		// A broken secondary path costs bandwidth, not the session.
		if (fds[3].revents & (POLLHUP | POLLERR))
			multipath_disable("secondary socket error");

		if (fds[0].revents & POLLIN)
		{
			auto packet = stream.receive();
			if (packet)
				std::visit(std::forward<T>(visitor), std::move(*packet));
		}

		if (fds[3].revents & POLLIN)
		{
			if (_multipath_secondary)
				multipath_poll_secondary();
			else
			{
				auto packet = secondary.receive();
				if (packet)
					std::visit(std::forward<T>(visitor), std::move(*packet));
			}
		}

		if (fds[1].revents & POLLIN)
		{
			auto packet = control.receive();
			if (packet)
				std::visit(std::forward<T>(visitor), std::move(*packet));
		}

		if (fds[2].revents & POLLIN)
		{
			auto packet = receive_from_main();
			if (packet)
				std::visit(std::forward<T>(visitor), std::move(*packet));
		}
		return r;
	}
};
} // namespace wivrn
